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
 * Writes exactly one {@link AuditCategory#QUERY_COMPLETED} audit record per PPL query. It is a
 * Security-owned {@link ActionFilter} on the PPL transport action {@code cluster:admin/opensearch/ppl},
 * ordered immediately after {@code SecurityFilter} (which runs at {@link Integer#MIN_VALUE}), so it
 * observes the terminal outcome of every PPL query that security admits — including the no-search
 * outcomes (analysis error, empty fold, workload-management rejection, child mapping-fetch denial)
 * that a per-search listener never sees.
 *
 * <p><b>Classification order:</b> timeout, then workload-management rejection, then the generic cancel
 * reason, then an attributable security denial, then an unattributable cancellation, then a generic
 * engine error. A timeout cancels the query's own task with a reason, so it is tested before the
 * generic cancel-reason check or it would be mislabelled {@code cancel_api}.</p>
 *
 * <p><b>Structural, not string-parsed, where possible.</b> The exception the filter sees on failure is
 * SQL's wrapped error, but that type chains the original exception via the standard
 * {@link Throwable#getCause()} mechanism, so the structural cause (e.g. {@link OpenSearchSecurityException},
 * {@link OpenSearchRejectedExecutionException}, {@link TaskCancelledException}, SQL's
 * {@code QueryTimeoutException}) is reachable without parsing any message. The one message-derived
 * fallback is the timeout check off the task's cancel reason, used only when the structural
 * {@code QueryTimeoutException} is absent.</p>
 *
 * <p><b>Phase-1 workload-management scope.</b> This filter classifies a WLM <i>rejection</i> (core
 * throws {@link OpenSearchRejectedExecutionException} at admission) as {@code source=wlm, type=rejected}
 * and records the client-asserted workload group id from the {@code workloadGroupId} header. It does
 * NOT yet carry the WLM resource numbers (resource type / limit / threshold / usage), nor can it
 * reliably attribute a WLM mid-flight <i>cancel</i> (which surfaces as a generic
 * {@link TaskCancelledException} on the coordinator task and is recorded {@code source=unknown}):
 * both need a core notifier API that is not upstream yet. Those are an additive follow-up — see the
 * {@code addWlm} seam.</p>
 */
public class QueryCompletedAuditFilter implements ActionFilter {

    private static final Logger log = LogManager.getLogger(QueryCompletedAuditFilter.class);

    // Cross-plugin contract with sql: the PPL transport action name. sql registers this action; security
    // has no compile dependency on sql, so it is matched by string.
    static final String PPL_ACTION = "cluster:admin/opensearch/ppl";

    // Cross-plugin contract with sql: sql's timeout exception, matched by fully-qualified name in the
    // cause chain because security does not depend on sql.
    private static final String QUERY_TIMEOUT_EXCEPTION = "org.opensearch.sql.opensearch.executor.QueryTimeoutException";
    private static final String TIMEOUT_REASON_PREFIX = "Query execution timed out after ";

    // Cross-plugin contract with sql: accessor method names on the PPL transport request, invoked by
    // reflection (security has no sql type on its compile path). A rename on the sql side must fail the
    // reflection test (QueryCompletedAuditFilterReflectionTest) loudly rather than silently degrade the record.
    static final String PPL_REQUEST_QUERY_ACCESSOR = "getRequest";
    static final String PPL_REQUEST_PATH_ACCESSOR = "getPath";

    /**
     * ThreadContext transient carrying the HTTP status the PPL REST handler sent to the client.
     * {@code SecurityRestFilter}'s {@link StatusCapturingRestChannel} writes it at {@code sendResponse};
     * {@link #safeRecord} reads it. One source of truth — the literal status the client received — so
     * Security performs no status mapping of its own. Request-scoped (core stashes a fresh ThreadContext
     * per REST request), so it never leaks across requests.
     */
    public static final String RESPONSE_STATUS_TRANSIENT = "_opendistro_security_ppl_response_status";

    /**
     * Recorded in {@link AuditMessage#REST_RESPONSE_STATUS} when the status was not captured — a failure
     * whose response was never sent on the channel (e.g. the channel closed before send). 0 is not a
     * valid HTTP status, so a consumer can tell "not captured" from a real code.
     */
    static final int STATUS_NOT_CAPTURED = 0;

    // SecurityFilter.order() == Integer.MIN_VALUE, so this is the earliest an external filter can run:
    // strictly AFTER authorization, which is required for an audit filter.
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

        final long startNanos = System.nanoTime();
        final ThreadContext tc = threadPool.getThreadContext();
        final User user = tc.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        final String userName = user == null ? null : user.getName();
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
            // Origin is REST for a PPL query; an unknown origin is treated as REST by the gate.
            if (!auditLog.isQueryCompletedAuditEnabled(userName, Origin.REST)) {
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
                if (workloadGroupId != null) {
                    msg.addQueryWlm(workloadGroupId, null, null, null, null, null);
                }
            } else {
                msg.addRequestResult("failure");
                Classification c = classify(task, failure);
                msg.addQueryFailureDetails(c.type, c.source, c.message);
                addWlm(msg, workloadGroupId);
            }
            auditLog.logQueryCompleted(msg);
        } catch (Exception recordingError) {
            // An audit-write failure must never affect the user's response.
            log.error("Failed to write QUERY_COMPLETED audit record", recordingError);
        }
    }

    /**
     * Adds the {@code audit_wlm} group id when one was asserted on the request. Phase 1 records only the
     * client-asserted {@code workloadGroupId} header; the WLM resource numbers (type/limit/threshold/usage)
     * are a follow-up that needs a core notifier API not upstream yet. This method is the seam for that
     * follow-up: it is where the resolved resource detail will be passed through to
     * {@link AuditMessage#addQueryWlm}.
     */
    private void addWlm(AuditMessage msg, String headerGroupId) {
        if (headerGroupId != null) {
            msg.addQueryWlm(headerGroupId, null, null, null, null, null);
        }
    }

    /**
     * Classifies a failed PPL query into the record's {@code type}/{@code source}, following the order
     * documented on the class. Keyed on structural causes except the timeout message fallback.
     */
    private Classification classify(Task task, Exception e) {
        final String cancelReason = cancelReason(task);
        final boolean structuralTimeout = causeChainHasName(e, QUERY_TIMEOUT_EXCEPTION);
        final boolean reasonTimeout = cancelReason != null && cancelReason.startsWith(TIMEOUT_REASON_PREFIX);

        // 1. timeout (before the generic cancel-reason check)
        if (structuralTimeout || reasonTimeout) {
            String message = cancelReason != null ? cancelReason : messageOf(e);
            return new Classification("cancelled", "timeout", message);
        }
        // 2. workload-management rejection (core throws OpenSearchRejectedExecutionException at admission)
        if (causeChainHas(e, OpenSearchRejectedExecutionException.class)) {
            return new Classification("rejected", "wlm", messageOf(e));
        }
        // 3. cancel via the task API (reason is set on our own task, and it is not a timeout)
        if (cancelReason != null) {
            return new Classification("cancelled", "cancel_api", cancelReason);
        }
        // 4. security denial, reached structurally through the cause chain
        if (causeChainHas(e, OpenSearchSecurityException.class)) {
            return new Classification("denied", "security", messageOf(e));
        }
        // 5. cancelled, but no attributable canceller (today: search backpressure, or a WLM mid-flight
        // cancel whose reason is set on the child search task, not this coordinator task — phase-1 limit)
        if (causeChainHas(e, TaskCancelledException.class)) {
            return new Classification("cancelled", "unknown", messageOf(e));
        }
        // 6. everything else is the engine refusing or failing the query
        return new Classification("error", "engine", messageOf(e));
    }

    /**
     * The HTTP status the client received, read from {@link #RESPONSE_STATUS_TRANSIENT}, which
     * {@code SecurityRestFilter}'s {@link StatusCapturingRestChannel} stamped with the literal
     * {@code RestResponse.status()} the PPL handler sent. Fallback when the status was not captured
     * (no response sent on the channel): a success is {@code 200} (the PPL handler sends {@code OK} on
     * success); a failure is {@link #STATUS_NOT_CAPTURED}.
     */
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

    private static boolean causeChainHas(Throwable t, Class<?> type) {
        Set<Throwable> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (Throwable c = t; c != null && seen.add(c); c = c.getCause()) {
            if (type.isInstance(c)) {
                return true;
            }
        }
        return false;
    }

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
