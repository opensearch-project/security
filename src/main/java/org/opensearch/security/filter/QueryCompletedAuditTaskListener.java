/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import com.google.common.annotations.VisibleForTesting;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.tasks.TaskCancelledException;
import org.opensearch.core.tasks.resourcetracker.TaskResourceUsage;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.impl.AbstractAuditLog;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
import org.opensearch.tasks.TaskManager;
import org.opensearch.tasks.TaskOutcome;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.wlm.WorkloadGroupTask;

/**
 * Writes one {@link AuditCategory#QUERY_COMPLETED} audit record per PPL query, as a node-wide
 * {@link TaskManager.TaskEventListeners}. It captures the task outcome at completion and writes the
 * record once the response has been delivered, when {@link StatusCapturingRestChannel} has recorded
 * the HTTP status and result-set counts the client received.
 */
public class QueryCompletedAuditTaskListener implements TaskManager.TaskEventListeners {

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

    /** HTTP status {@link StatusCapturingRestChannel} captured for the current request. Request-scoped. */
    public static final String RESPONSE_STATUS_TRANSIENT = "_opendistro_security_ppl_response_status";
    /** REST path {@link SecurityRestFilter} saw for a {@code /_plugins/_ppl} request; absent for a call through a client. */
    public static final String REQUEST_PATH_TRANSIENT = "_opendistro_security_ppl_request_path";
    public static final String RESULT_ROW_COUNT_TRANSIENT = "_opendistro_security_ppl_row_count";
    public static final String RESULT_COLUMN_COUNT_TRANSIENT = "_opendistro_security_ppl_column_count";

    // 0 is not a valid HTTP status, so a consumer can tell "not captured" from a real code.
    static final int STATUS_NOT_CAPTURED = 0;

    // Core's post-send event removes each parked entry; this LRU cap is a second guard so a task whose
    // delivery event somehow never fires cannot grow the map without bound.
    static final int MAX_PARKED_TASKS = 10_000;

    private final AuditLogImpl auditLog;
    private final ClusterService clusterService;
    private final ThreadPool threadPool;
    // Carries the completion outcome from onTaskCompleted to onTaskResponseDelivered, keyed by task id.
    private final Map<Long, Parked> parked = Collections.synchronizedMap(new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, Parked> eldest) {
            return size() > MAX_PARKED_TASKS;
        }
    });

    public QueryCompletedAuditTaskListener(AuditLogImpl auditLog, ClusterService clusterService, ThreadPool threadPool) {
        this.auditLog = auditLog;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
    }

    @Override
    public void onTaskCompleted(Task task, TaskOutcome outcome) {
        // Null comes from paths that never fire onTaskResponseDelivered, so a parked entry would never be removed.
        if (outcome == null || !PPL_ACTION.equals(task.getAction())) {
            return;
        }
        try {
            final ThreadContext tc = threadPool.getThreadContext();
            final User user = tc.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
            final String userName = user == null ? null : user.getName();
            final String requestPath = tc.getTransient(REQUEST_PATH_TRANSIENT);
            if (requestPath != null && !StatusCapturingRestChannel.isPplQueryRoute(requestPath)) {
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
            parked.put(task.getId(), new Parked(success, failure, userName, workloadGroupId, queryText, requestPath, origin));
        } catch (Exception e) {
            // Capturing must never disturb the request path it runs on.
            parked.remove(task.getId());
            log.error("Failed to capture QUERY_COMPLETED task data", e);
        }
    }

    @VisibleForTesting
    boolean isParked(long taskId) {
        return parked.containsKey(taskId);
    }

    @Override
    public void onTaskResponseDelivered(Task task) {
        if (!PPL_ACTION.equals(task.getAction())) {
            return;
        }
        final Parked p = parked.remove(task.getId());
        if (p == null) {
            return;
        }
        try {
            writeRecord(task, p);
        } catch (Exception recordingError) {
            // An audit-write failure must never affect the user's response.
            log.error("Failed to write QUERY_COMPLETED audit record", recordingError);
        }
    }

    private void writeRecord(Task task, Parked p) {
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
            msg.addResponseStatus(responseStatusForRecord(p.success));
        }

        if (p.success) {
            msg.addRequestResult("success");
            if (rest) {
                addResultSet(msg);
            }
        } else {
            msg.addRequestResult("failure");
            Classification c = classify(task, p.failure);
            msg.addQueryFailureDetails(c.type, c.source, c.message);
        }
        addWlm(msg, p.workloadGroupId);
        addTaskResourceStats(msg, task);
        auditLog.logQueryCompleted(msg);
    }

    private void addWlm(AuditMessage msg, String workloadGroupId) {
        if (workloadGroupId != null) {
            msg.addQueryWlm(workloadGroupId, null, null, null, null, null);
        }
    }

    // Read after unregister: final for the task's own thread, though a worker thread may close its scope
    // later, so a lookahead scope's usage can land after this. A non-empty resourceStats map means tracking
    // was active for the task, so the field is omitted (never zero-filled) when tracking is off.
    private void addTaskResourceStats(AuditMessage msg, Task task) {
        if (task.supportsResourceTracking() && !task.getResourceStats().isEmpty()) {
            TaskResourceUsage usage = task.getTotalResourceStats();
            msg.addTaskResourceStats(usage.getCpuTimeInNanos(), usage.getMemoryInBytes());
        }
    }

    private void addResultSet(AuditMessage msg) {
        final ThreadContext tc = threadPool.getThreadContext();
        final Integer rowCount = tc.getTransient(RESULT_ROW_COUNT_TRANSIENT);
        final Integer columnCount = tc.getTransient(RESULT_COLUMN_COUNT_TRANSIENT);
        if (rowCount != null && columnCount != null) {
            msg.addResultSet(rowCount, columnCount);
        }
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

    private int responseStatusForRecord(boolean success) {
        final Integer captured = threadPool.getThreadContext().getTransient(RESPONSE_STATUS_TRANSIENT);
        if (captured != null) {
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

    private static final class Parked {
        final boolean success;
        final Exception failure;
        final String userName;
        final String workloadGroupId;
        final String queryText;
        final String requestPath;
        final Origin origin;

        Parked(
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
