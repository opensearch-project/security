/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.io.IOException;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.tasks.TaskCancelledException;
import org.opensearch.core.xcontent.DeprecationHandler;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestResponse;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.impl.AbstractAuditLog;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
import org.opensearch.tasks.TaskOutcome;
import org.opensearch.tasks.TaskOutcomeListener;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.wlm.WorkloadGroupTask;

/**
 * Writes one {@link AuditCategory#QUERY_COMPLETED} audit record per PPL query, as a node-wide
 * {@link TaskOutcomeListener}. For a REST query it leaves the outcome in the request's {@link RestAuditContext} at
 * completion, and the record is written after {@link AuditingRestChannel} sends the response, with the HTTP status and
 * result-set counts the client received. A query run through a client has no channel, so its record is written at completion.
 */
public class QueryCompletedAuditTaskListener implements TaskOutcomeListener {

    private static final Logger log = LogManager.getLogger(QueryCompletedAuditTaskListener.class);

    // The PPL action name, sql's timeout exception, and the PPL task's query-text accessor are matched
    // by string or reflection because security has no compile dependency on sql.
    static final String PPL_ACTION = "cluster:admin/opensearch/ppl";
    private static final String QUERY_TIMEOUT_EXCEPTION = "org.opensearch.sql.opensearch.executor.QueryTimeoutException";
    private static final String TIMEOUT_REASON_PREFIX = "Query execution timed out after ";
    // sql's PPLQueryTask keeps the submitted query text for Query Insights; the completion thread has
    // no access to the transport request, so the bare query is read off the task.
    static final String PPL_TASK_QUERY_TEXT_ACCESSOR = "getQueryInsightsQueryText";
    // sql's TransportPPLQueryRequest.getDescription() is "PPL: <query>" or "PPL [queryId=<id>]: <query>".
    private static final String PPL_TASK_DESCRIPTION_PREFIX = "PPL: ";
    private static final String PPL_TASK_DESCRIPTION_QUERY_ID_PREFIX = "PPL [queryId=";
    private static final String PPL_TASK_DESCRIPTION_QUERY_ID_END = "]: ";
    // sql's RestPPLQueryAction.QUERY_API_ENDPOINT, matched by string because Security does not depend on sql.
    private static final String PPL_QUERY_PATH = "/_plugins/_ppl";
    // sql's RestPPLGrammarAction route, which runs the PPL action with an empty query as a permission check.
    private static final String PPL_GRAMMAR_PATH = "/_plugins/_ppl/_grammar";
    // sql's RestPPLQueryAction.EXPLAIN_API_ENDPOINT.
    private static final String PPL_EXPLAIN_PATH = "/_plugins/_ppl/_explain";

    // 0 is not a valid HTTP status, so a consumer can tell "not captured" from a real code.
    static final int STATUS_NOT_CAPTURED = 0;

    private final AuditLogImpl auditLog;
    private final ClusterService clusterService;
    private final ThreadPool threadPool;

    public QueryCompletedAuditTaskListener(AuditLogImpl auditLog, ClusterService clusterService, ThreadPool threadPool) {
        this.auditLog = auditLog;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
    }

    // sql treats a request as explain by path.endsWith("/_explain") on the unstripped path, so "_explain/" runs the query.
    static boolean isPplQueryRoute(String path) {
        return isPplPath(path) && !PPL_GRAMMAR_PATH.equals(withoutTrailingSlashes(path)) && !path.endsWith("/_explain");
    }

    // Only sql's RestPPLQueryAction routes send a query response; other routes under /_plugins/_ppl keep their channel.
    static boolean isPplQueryResponseRoute(String path) {
        final String p = withoutTrailingSlashes(path);
        return PPL_QUERY_PATH.equals(p) || (PPL_EXPLAIN_PATH.equals(p) && !path.endsWith("/_explain"));
    }

    static boolean isPplPath(String path) {
        final String p = withoutTrailingSlashes(path);
        return p != null && (p.equals(PPL_QUERY_PATH) || p.startsWith(PPL_QUERY_PATH + "/"));
    }

    // RestController routing splits on "/" and drops trailing empty segments, so "/_plugins/_ppl/" reaches the same handler.
    private static String withoutTrailingSlashes(String path) {
        if (path == null) {
            return null;
        }
        int end = path.length();
        while (end > 1 && path.charAt(end - 1) == '/') {
            end--;
        }
        return path.substring(0, end);
    }

    @Override
    public boolean isEnabled(String action) {
        return PPL_ACTION.equals(action);
    }

    @Override
    public void onTaskCompleted(Task task, TaskOutcome outcome) {
        // Null comes from unregister paths other than TransportAction#execute, which carry no outcome to record.
        if (outcome == null) {
            return;
        }
        try {
            final ThreadContext tc = threadPool.getThreadContext();
            final User user = tc.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
            final String userName = user == null ? null : user.getName();
            final RestAuditContext restContext = RestAuditContext.current(tc);
            final String requestPath = restContext == null ? null : restContext.path();
            if (requestPath != null && !isPplQueryRoute(requestPath)) {
                return;
            }
            final Origin origin = requestPath != null ? Origin.REST : AbstractAuditLog.getOrigin(tc);
            if (!auditLog.isQueryCompletedAuditEnabled(userName, requestPath != null)) {
                return;
            }
            final String workloadGroupId = tc.getHeader(WorkloadGroupTask.WORKLOAD_GROUP_ID_HEADER);
            final String queryText = queryText(task);
            final boolean success = outcome.isSuccess();
            final Exception failure = outcome.getFailure();
            final PendingRecord record = new PendingRecord(
                task,
                new Outcome(success, failure, userName, workloadGroupId, queryText, requestPath, origin),
                restContext
            );
            if (restContext == null || !restContext.setResponseAuditor(record)) {
                record.write();
            }
        } catch (Exception e) {
            // Capturing must never disturb the request path it runs on.
            log.error("Failed to capture QUERY_COMPLETED task data", e);
        }
    }

    private void writeRecord(PendingRecord r) {
        final Task task = r.task;
        final Outcome p = r.outcome;
        final String path = p.requestPath;
        if (!auditLog.isQueryCompletedAuditEnabled(p.userName, path != null, path, PPL_ACTION)) {
            return;
        }
        // A query run through a client, with no REST request, has no HTTP response to describe.
        final boolean rest = path != null;
        final long durationMillis = (System.nanoTime() - task.getStartTimeNanos()) / 1_000_000L;

        AuditMessage msg = new AuditMessage(AuditCategory.QUERY_COMPLETED, clusterService, p.origin, null);
        msg.addEffectiveUser(p.userName);
        if (rest) {
            msg.addRestMethod(RestRequest.Method.POST);
            msg.addPath(path);
        }
        if (p.queryText != null) {
            msg.addUnescapedJsonToRequestBody(p.queryText);
        }
        msg.addRequestDurationMillis(durationMillis);
        if (rest) {
            msg.addResponseStatus(responseStatusForRecord(r.restContext, p.success));
        }

        if (p.success) {
            msg.addRequestResult("success");
            final int[] counts = r.resultSetCounts;
            if (rest && counts != null) {
                msg.addResultSet(counts[1], counts[0]);
            }
        } else {
            msg.addRequestResult("failure");
            Classification c = classify(task, p.failure);
            msg.addQueryFailureDetails(c.type, c.source, c.message);
        }
        addWlm(msg, p.workloadGroupId);
        auditLog.logQueryCompleted(msg);
    }

    private void addWlm(AuditMessage msg, String workloadGroupId) {
        if (workloadGroupId != null) {
            msg.addQueryWlm(workloadGroupId);
        }
    }

    // Returns {columnCount, rowCount} from the top-level schema and datarows arrays, or null; entries are skipped, not held.
    private static int[] countSchemaAndDatarows(BytesReference content) throws IOException {
        try (
            XContentParser parser = XContentHelper.createParser(
                NamedXContentRegistry.EMPTY,
                DeprecationHandler.IGNORE_DEPRECATIONS,
                content,
                XContentType.JSON
            )
        ) {
            if (parser.nextToken() != XContentParser.Token.START_OBJECT) {
                return null;
            }
            int columnCount = -1;
            int rowCount = -1;
            while (parser.nextToken() != XContentParser.Token.END_OBJECT) {
                final String field = parser.currentName();
                final XContentParser.Token value = parser.nextToken();
                if ("schema".equals(field) && value == XContentParser.Token.START_ARRAY) {
                    columnCount = countArrayEntries(parser);
                } else if ("datarows".equals(field) && value == XContentParser.Token.START_ARRAY) {
                    rowCount = countArrayEntries(parser);
                } else {
                    parser.skipChildren();
                }
            }
            return (columnCount < 0 || rowCount < 0) ? null : new int[] { columnCount, rowCount };
        }
    }

    private static int countArrayEntries(XContentParser parser) throws IOException {
        int count = 0;
        while (parser.nextToken() != XContentParser.Token.END_ARRAY) {
            count++;
            parser.skipChildren();
        }
        return count;
    }

    private Classification classify(Task task, Exception e) {
        final String cancelReason = cancelReason(task);
        final boolean structuralTimeout = causeChainHasName(e, QUERY_TIMEOUT_EXCEPTION);
        final boolean reasonTimeout = cancelReason != null && cancelReason.startsWith(TIMEOUT_REASON_PREFIX);

        // Timeout is checked before the generic cancel reason: a timeout cancels the task with a reason,
        // so it would otherwise be misread as cancel_api.
        if (structuralTimeout || reasonTimeout) {
            String message = cancelReason != null ? cancelReason : messageOf(e);
            return new Classification("cancelled", "timeout", message);
        }
        if (ExceptionsHelper.unwrap(e, OpenSearchRejectedExecutionException.class) != null) {
            return new Classification("rejected", "wlm", messageOf(e));
        }
        if (cancelReason != null) {
            return new Classification("cancelled", "cancel_api", cancelReason);
        }
        if (ExceptionsHelper.unwrap(e, OpenSearchSecurityException.class) != null) {
            return new Classification("denied", "security", messageOf(e));
        }
        if (ExceptionsHelper.unwrap(e, TaskCancelledException.class) != null) {
            return new Classification("cancelled", "unknown", messageOf(e));
        }
        return new Classification("error", "engine", messageOf(e));
    }

    private static int responseStatusForRecord(RestAuditContext restContext, boolean success) {
        final int captured = restContext == null ? STATUS_NOT_CAPTURED : restContext.responseStatus();
        if (captured != STATUS_NOT_CAPTURED) {
            return captured;
        }
        return success ? 200 : STATUS_NOT_CAPTURED;
    }

    private static String cancelReason(Task task) {
        if (task instanceof CancellableTask ct && ct.isCancelled()) {
            return ct.getReasonCancelled();
        }
        return null;
    }

    // sql's QueryTimeoutException is not on security's compile path, so it is matched by name; the
    // Class-based checks use ExceptionsHelper.unwrap.
    private static boolean causeChainHasName(Throwable t, String className) {
        Set<Throwable> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (Throwable c = t; c != null && seen.add(c); c = c.getCause()) {
            if (c.getClass().getName().equals(className)) {
                return true;
            }
        }
        return false;
    }

    private static String messageOf(Throwable t) {
        Set<Throwable> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        String message = null;
        for (Throwable c = t; c != null && seen.add(c); c = c.getCause()) {
            if (c.getMessage() != null && !c.getMessage().isEmpty()) {
                message = c.getMessage();
            }
        }
        return message;
    }

    // The accessor stays null for a task another plugin's copy of the sql classes built, so its query is read from the description.
    private static String queryText(Task task) {
        final String text = reflectString(task, PPL_TASK_QUERY_TEXT_ACCESSOR);
        if (text != null) {
            return text;
        }
        final String description = task.getDescription();
        if (description == null) {
            return null;
        }
        if (description.startsWith(PPL_TASK_DESCRIPTION_PREFIX)) {
            return description.substring(PPL_TASK_DESCRIPTION_PREFIX.length());
        }
        if (description.startsWith(PPL_TASK_DESCRIPTION_QUERY_ID_PREFIX)) {
            final int end = description.indexOf(PPL_TASK_DESCRIPTION_QUERY_ID_END);
            // A queryId or query holding "]: " makes the split ambiguous, so the body is left out.
            if (end > 0 && end == description.lastIndexOf(PPL_TASK_DESCRIPTION_QUERY_ID_END)) {
                return description.substring(end + PPL_TASK_DESCRIPTION_QUERY_ID_END.length());
            }
        }
        return null;
    }

    private static String reflectString(Object target, String method) {
        if (target == null) {
            return null;
        }
        try {
            Object o = target.getClass().getMethod(method).invoke(target);
            return o == null ? null : o.toString();
        } catch (ReflectiveOperationException | RuntimeException ignored) {
            return null;
        }
    }

    private final class PendingRecord implements RestAuditContext.ResponseAuditor {
        private final Task task;
        private final Outcome outcome;
        private final RestAuditContext restContext;
        private final AtomicBoolean written = new AtomicBoolean();
        private volatile int[] resultSetCounts;

        PendingRecord(Task task, Outcome outcome, RestAuditContext restContext) {
            this.task = task;
            this.outcome = outcome;
            this.restContext = restContext;
        }

        @Override
        public void onResponse(RestResponse response) {
            if (response.status() != RestStatus.OK || !isPplQueryResponseRoute(outcome.requestPath)) {
                return;
            }
            final String contentType = response.contentType();
            if (contentType == null || !contentType.contains("application/json")) {
                return;
            }
            try {
                final BytesReference content = response.content();
                if (content != null) {
                    resultSetCounts = countSchemaAndDatarows(content);
                }
            } catch (Exception ignored) {
                // A malformed or unexpected body must never affect the response; the counts are omitted.
            }
        }

        @Override
        public void afterResponseSent() {
            write();
        }

        void write() {
            if (written.compareAndSet(false, true) == false) {
                return;
            }
            try {
                writeRecord(this);
            } catch (Exception recordingError) {
                // An audit-write failure must never affect the user's response.
                log.error("Failed to write QUERY_COMPLETED audit record", recordingError);
            }
        }
    }

    private static final class Outcome {
        final boolean success;
        final Exception failure;
        final String userName;
        final String workloadGroupId;
        final String queryText;
        final String requestPath;
        final Origin origin;

        Outcome(
            boolean success,
            Exception failure,
            String userName,
            String workloadGroupId,
            String queryText,
            String requestPath,
            Origin origin
        ) {
            this.success = success;
            this.failure = failure;
            this.userName = userName;
            this.workloadGroupId = workloadGroupId;
            this.queryText = queryText;
            this.requestPath = requestPath;
            this.origin = origin;
        }
    }

    private static final class Classification {
        final String type;
        final String source;
        final String message;

        Classification(String type, String source, String message) {
            this.type = type;
            this.source = source;
            this.message = message;
        }
    }
}
