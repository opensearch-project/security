/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.util.IdentityHashMap;
import java.util.Set;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.support.ActionFilter;
import org.opensearch.action.support.ActionFilterChain;
import org.opensearch.action.support.ActionRequestMetadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.tasks.TaskCancelledException;
import org.opensearch.core.tasks.resourcetracker.TaskResourceUsage;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.wlm.WorkloadGroupTask;

/**
 * Writes one {@link AuditCategory#QUERY_COMPLETED} audit record per PPL query, as a Security-owned
 * {@link ActionFilter} on the PPL transport action.
 */
public class QueryCompletedAuditFilter implements ActionFilter {

    private static final Logger log = LogManager.getLogger(QueryCompletedAuditFilter.class);

    // The PPL action name, sql's timeout exception, and the PPL request accessors are matched by string
    // or reflection because security has no compile dependency on sql.
    static final String PPL_ACTION = "cluster:admin/opensearch/ppl";
    private static final String QUERY_TIMEOUT_EXCEPTION = "org.opensearch.sql.opensearch.executor.QueryTimeoutException";
    private static final String TIMEOUT_REASON_PREFIX = "Query execution timed out after ";
    static final String PPL_REQUEST_QUERY_ACCESSOR = "getRequest";
    static final String PPL_REQUEST_PATH_ACCESSOR = "getPath";

    /** The HTTP status {@link StatusCapturingRestChannel} captured for the current request. Request-scoped. */
    public static final String RESPONSE_STATUS_TRANSIENT = "_opendistro_security_ppl_response_status";
    public static final String RESULT_ROW_COUNT_TRANSIENT = "_opendistro_security_ppl_row_count";
    public static final String RESULT_COLUMN_COUNT_TRANSIENT = "_opendistro_security_ppl_column_count";

    // 0 is not a valid HTTP status, so a consumer can tell "not captured" from a real code.
    static final int STATUS_NOT_CAPTURED = 0;

    // Must run immediately after SecurityFilter (Integer.MIN_VALUE), i.e. after authorization.
    private static final int ORDER = Integer.MIN_VALUE + 1;

    private final AuditLogImpl auditLog;
    private final ClusterService clusterService;
    private final ThreadPool threadPool;

    public QueryCompletedAuditFilter(AuditLogImpl auditLog, ClusterService clusterService, ThreadPool threadPool) {
        this.auditLog = auditLog;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
    }

    @Override
    public int order() {
        return ORDER;
    }

    @Override
    public <Request extends ActionRequest, Response extends ActionResponse> void apply(
        Task task,
        String action,
        Request request,
        ActionRequestMetadata<Request, Response> actionRequestMetadata,
        ActionListener<Response> listener,
        ActionFilterChain<Request, Response> chain
    ) {
        if (!PPL_ACTION.equals(action)) {
            chain.proceed(task, action, request, listener);
            return;
        }

        final ThreadContext tc = threadPool.getThreadContext();
        final User user = tc.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        final String userName = user == null ? null : user.getName();
        // Cheap enable check before reflection and wrapping; ignore_requests (needs the path) is re-checked at record time.
        if (!auditLog.isQueryCompletedAuditEnabled(userName, Origin.REST)) {
            chain.proceed(task, action, request, listener);
            return;
        }

        final long startNanos = System.nanoTime();
        final String workloadGroupId = tc.getHeader(WorkloadGroupTask.WORKLOAD_GROUP_ID_HEADER);
        final String queryText = reflectString(request, PPL_REQUEST_QUERY_ACCESSOR);
        final String path = reflectString(request, PPL_REQUEST_PATH_ACCESSOR);

        ActionListener<Response> wrapped = new ActionListener<>() {
            @Override
            public void onResponse(Response response) {
                try {
                    listener.onResponse(response);
                } finally {
                    safeRecord(task, true, null, userName, workloadGroupId, queryText, path, startNanos);
                }
            }

            @Override
            public void onFailure(Exception e) {
                try {
                    listener.onFailure(e);
                } finally {
                    safeRecord(task, false, e, userName, workloadGroupId, queryText, path, startNanos);
                }
            }
        };
        chain.proceed(task, action, request, wrapped);
    }

    private void safeRecord(
        Task task,
        boolean success,
        Exception failure,
        String userName,
        String workloadGroupId,
        String queryText,
        String path,
        long startNanos
    ) {
        try {
            if (!auditLog.isQueryCompletedAuditEnabled(userName, Origin.REST, path, PPL_ACTION)) {
                return;
            }
            final long durationMillis = (System.nanoTime() - startNanos) / 1_000_000L;

            AuditMessage msg = new AuditMessage(AuditCategory.QUERY_COMPLETED, clusterService, Origin.REST, null);
            msg.addEffectiveUser(userName);
            msg.addRestMethod(RestRequest.Method.POST);
            if (path != null) {
                msg.addPath(path);
            }
            if (queryText != null) {
                msg.addUnescapedJsonToRequestBody(queryText);
            }
            msg.addRequestDurationMillis(durationMillis);
            msg.addResponseStatus(responseStatusForRecord(success));

            if (success) {
                msg.addRequestResult("success");
                addResultSet(msg);
            } else {
                msg.addRequestResult("failure");
                Classification c = classify(task, failure);
                msg.addQueryFailureDetails(c.type, c.source, c.message);
            }
            addWlm(msg, workloadGroupId);
            addTaskResourceStats(msg, task);
            auditLog.logQueryCompleted(msg);
        } catch (Exception recordingError) {
            // An audit-write failure must never affect the user's response.
            log.error("Failed to write QUERY_COMPLETED audit record", recordingError);
        }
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
        if (task != null && task.supportsResourceTracking() && !task.getResourceStats().isEmpty()) {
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
