/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.tasks.TaskCancelledException;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.AuditTestUtils;
import org.opensearch.security.auditlog.config.AuditConfig;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.auditlog.integration.TestAuditlogImpl;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.test.AbstractSecurityUnitTest;
import org.opensearch.security.test.SingleClusterTest;
import org.opensearch.security.user.User;
import org.opensearch.sql.opensearch.executor.QueryTimeoutException;
import org.opensearch.tasks.ActionCompletionDispatcher;
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
import org.opensearch.tasks.TaskManager;
import org.opensearch.tasks.TaskOutcome;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.wlm.WorkloadGroupTask;

import tools.jackson.databind.InjectableValues;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link QueryCompletedAuditTaskListener}: record shape, the failure classification
 * matrix, status/path/count capture via the request's {@link RestAuditContext}, and the audit gate. Security has no sql
 * dependency, so a security-local {@link WrappedQueryException} models sql's cause-chained error and
 * a {@link TestPplTask} stands in for sql's PPLQueryTask. Completions go through core's {@link ActionCompletionDispatcher}.
 */
public class QueryCompletedAuditTaskListenerTest {

    private static final String QUERY = "source=t | head 1";
    private static final String PATH = "/_plugins/_ppl";

    /** Stands in for sql's cause-chaining error wrapper; carries a message and chains a cause. */
    static final class WrappedQueryException extends RuntimeException {
        WrappedQueryException(Throwable cause) {
            super(cause == null ? null : cause.getMessage(), cause);
        }
    }

    /** A PPL task with sql's description format. */
    static final class TestPplTask extends CancellableTask {
        TestPplTask(String queryText) {
            super(1, "transport", QueryCompletedAuditTaskListener.PPL_ACTION, "PPL: " + queryText, TaskId.EMPTY_TASK_ID, Map.of());
        }

        @Override
        public boolean shouldCancelChildrenOnCancellation() {
            return false;
        }
    }

    private static ClusterService mockClusterService() {
        ClusterService clusterService = mock(ClusterService.class);
        DiscoveryNode node = mock(DiscoveryNode.class);
        when(clusterService.localNode()).thenReturn(node);
        when(clusterService.getClusterName()).thenReturn(new ClusterName("test"));
        when(node.getHostAddress()).thenReturn("127.0.0.1");
        when(node.getHostName()).thenReturn("localhost");
        when(node.getName()).thenReturn("node");
        when(node.getId()).thenReturn("id");
        return clusterService;
    }

    private static Task pplTask() {
        Task task = mock(Task.class);
        when(task.getAction()).thenReturn(QueryCompletedAuditTaskListener.PPL_ACTION);
        return task;
    }

    private static CancellableTask cancelledPplTask(String reason) {
        CancellableTask task = mock(CancellableTask.class);
        when(task.getAction()).thenReturn(QueryCompletedAuditTaskListener.PPL_ACTION);
        when(task.isCancelled()).thenReturn(true);
        when(task.getReasonCancelled()).thenReturn(reason);
        return task;
    }

    /** Completes {@code task} with {@code outcome} the way TransportAction does, through core's dispatcher. */
    static void complete(QueryCompletedAuditTaskListener listener, Task task, TaskOutcome outcome) {
        final ActionCompletionDispatcher dispatcher = new TaskManager(Settings.EMPTY, mock(ThreadPool.class), Set.of()).actionCompletions();
        dispatcher.addListener(listener);
        final ActionCompletionDispatcher.Tracker tracker = dispatcher.start(task);
        if (tracker != null) {
            tracker.complete(task, outcome.isSuccess() ? null : outcome.getFailure());
        }
    }

    /** Context fixture: carries the optional workloadGroupId header and the captured record. */
    private static final class Fixture {
        final AuditLogImpl auditLog = mock(AuditLogImpl.class);
        final ThreadContext tc = new ThreadContext(Settings.EMPTY);
        final AtomicReference<AuditMessage> captured = new AtomicReference<>();
        String responseBody = "{}";

        Fixture(boolean auditEnabled) {
            when(auditLog.isQueryCompletedAuditEnabled(any(), anyBoolean())).thenReturn(auditEnabled);
            when(auditLog.isQueryCompletedAuditEnabled(any(), anyBoolean(), any(), any())).thenReturn(auditEnabled);
            doAnswer(inv -> {
                captured.set(inv.getArgument(0));
                return null;
            }).when(auditLog).logQueryCompleted(any());
        }
    }

    /**
     * Drives the listener: the REST filter's request path and channel are set, completion carries the outcome, then the channel's
     * capture of status is simulated, then the channel writes the pending record after sending (the real ordering).
     */
    private static AuditMessage run(
        Fixture f,
        Task task,
        boolean success,
        Exception failure,
        Integer capturedStatus,
        String workloadGroupId,
        String path
    ) {
        if (workloadGroupId != null) {
            f.tc.putHeader(WorkloadGroupTask.WORKLOAD_GROUP_ID_HEADER, workloadGroupId);
        }
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);

        QueryCompletedAuditTaskListener listener = new QueryCompletedAuditTaskListener(f.auditLog, mockClusterService(), threadPool);

        final RestAuditContext ctx = path == null ? null : restContextWithChannel(f.tc, path);
        complete(listener, task, success ? TaskOutcome.SUCCESS : TaskOutcome.failure(failure));
        if (ctx != null) {
            if (capturedStatus != null) {
                ctx.onResponse(
                    new BytesRestResponse(RestStatus.fromCode(capturedStatus), "application/json; charset=UTF-8", f.responseBody)
                );
            }
            ctx.onResponseSent();
        }
        return f.captured.get();
    }

    /** The context {@link SecurityRestFilter} leaves for a request that {@link AuditingRestChannel} wraps. */
    static RestAuditContext restContextWithChannel(ThreadContext tc, String path) {
        RestAuditContext ctx = new RestAuditContext(path);
        tc.putTransient(RestAuditContext.TRANSIENT, ctx);
        ctx.attachChannel();
        return ctx;
    }

    /** What {@link AuditingRestChannel} does for one response: report it, send it, report it sent. */
    static void send(RestAuditContext ctx, int status) {
        ctx.onResponse(new BytesRestResponse(RestStatus.fromCode(status), "application/json; charset=UTF-8", "{}"));
        ctx.onResponseSent();
    }

    private static AuditMessage run(Fixture f, Task task, boolean success, Exception failure, Integer capturedStatus, String wlm) {
        return run(f, task, success, failure, capturedStatus, wlm, PATH);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> failureDetails(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get(AuditMessage.REQUEST_FAILURE_DETAILS);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> wlm(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get(AuditMessage.QUERY_WLM);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> resultSet(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get("audit_result_set");
    }

    @Test
    public void success_recordsResultStatusDurationAndQueryText() {
        AuditMessage r = run(new Fixture(true), new TestPplTask(QUERY), true, null, 200, null);
        assertNotNull(r);
        Map<String, Object> m = r.getAsMap();
        assertEquals("success", m.get(AuditMessage.REQUEST_RESULT));
        assertEquals(200, m.get(AuditMessage.REST_RESPONSE_STATUS));
        assertEquals(RestRequest.Method.POST, m.get(AuditMessage.REST_REQUEST_METHOD));
        assertNotNull(m.get(AuditMessage.REQUEST_DURATION_MILLIS));
        assertEquals(PATH, m.get(AuditMessage.REST_REQUEST_PATH));
        assertEquals(Origin.REST, m.get(AuditMessage.ORIGIN));
        assertEquals(QUERY, m.get(AuditMessage.REQUEST_BODY));
    }

    @Test
    public void success_noCapturedStatus_defaultsTo200() {
        AuditMessage r = run(new Fixture(true), pplTask(), true, null, null, null);
        assertEquals(200, r.getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    @Test
    public void failure_noCapturedStatus_isNotCapturedSentinel() {
        AuditMessage r = run(new Fixture(true), pplTask(), false, new WrappedQueryException(new RuntimeException("x")), null, null);
        assertEquals(0, r.getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    @Test
    public void failure_securityDenial() {
        AuditMessage r = run(
            new Fixture(true),
            pplTask(),
            false,
            new WrappedQueryException(new OpenSearchSecurityException("no permissions for [cluster:admin/opensearch/ppl]")),
            403,
            null
        );
        assertEquals("failure", r.getAsMap().get(AuditMessage.REQUEST_RESULT));
        assertEquals("denied", failureDetails(r).get("type"));
        assertEquals("security", failureDetails(r).get("source"));
        assertEquals(403, r.getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    @Test
    public void failure_wlmReject_isRejectedWithHeaderGroupId() {
        AuditMessage r = run(
            new Fixture(true),
            pplTask(),
            false,
            new WrappedQueryException(new OpenSearchRejectedExecutionException("WorkloadGroup grpA is already contended.")),
            429,
            "grpA"
        );
        assertEquals("rejected", failureDetails(r).get("type"));
        assertEquals("wlm", failureDetails(r).get("source"));
        assertEquals(429, r.getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
        assertEquals("grpA", wlm(r).get("workload_group_id"));
    }

    @Test
    public void failure_engineError_isGenericEngine() {
        AuditMessage r = run(
            new Fixture(true),
            pplTask(),
            false,
            new WrappedQueryException(new IllegalArgumentException("Field [nope] could not be resolved")),
            400,
            null
        );
        assertEquals("error", failureDetails(r).get("type"));
        assertEquals("engine", failureDetails(r).get("source"));
    }

    @Test
    public void failure_taskCancelledWithoutReason_isUnknown() {
        AuditMessage r = run(new Fixture(true), pplTask(), false, new TaskCancelledException("cancelled"), 500, null);
        assertEquals("cancelled", failureDetails(r).get("type"));
        assertEquals("unknown", failureDetails(r).get("source"));
    }

    @Test
    public void failure_timeout_fromCancelReasonPrefix() {
        AuditMessage r = run(
            new Fixture(true),
            cancelledPplTask("Query execution timed out after 30000ms"),
            false,
            new WrappedQueryException(new RuntimeException("timed out")),
            500,
            null
        );
        assertEquals("cancelled", failureDetails(r).get("type"));
        assertEquals("timeout", failureDetails(r).get("source"));
    }

    @Test
    public void failure_timeout_fromQueryTimeoutExceptionInTheCauseChain() {
        AuditMessage r = run(
            new Fixture(true),
            pplTask(),
            false,
            new WrappedQueryException(new QueryTimeoutException("Query execution timed out after 5s")),
            500,
            null
        );
        assertEquals("cancelled", failureDetails(r).get("type"));
        assertEquals("timeout", failureDetails(r).get("source"));
        assertEquals("Query execution timed out after 5s", failureDetails(r).get("message"));
    }

    @Test
    public void failureMessage_isTheDeepestNonEmptyMessage() {
        AuditMessage r = run(
            new Fixture(true),
            pplTask(),
            false,
            new RuntimeException("Failed to execute PPL: index [x] missing", new RuntimeException("x")),
            500,
            null
        );
        assertEquals("x", failureDetails(r).get("message"));
    }

    @Test
    public void failure_cancelApi_fromNonTimeoutCancelReason() {
        AuditMessage r = run(
            new Fixture(true),
            cancelledPplTask("task cancelled by user"),
            false,
            new WrappedQueryException(new RuntimeException("boom")),
            500,
            null
        );
        assertEquals("cancelled", failureDetails(r).get("type"));
        assertEquals("cancel_api", failureDetails(r).get("source"));
    }

    @Test
    public void failureMessage_isWhitespaceCollapsed() {
        AuditMessage r = run(
            new Fixture(true),
            pplTask(),
            false,
            new WrappedQueryException(new IllegalArgumentException("line one\n   line two\t tabs")),
            400,
            null
        );
        assertEquals("line one line two tabs", failureDetails(r).get("message"));
    }

    @Test
    public void exceptionWhileCapturing_isSwallowedAndWritesNothing() {
        Fixture f = new Fixture(true);
        when(f.auditLog.isQueryCompletedAuditEnabled(any(), anyBoolean())).thenThrow(new IllegalStateException("gate failed"));
        complete(listener(f), pplTask(), TaskOutcome.SUCCESS);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void gateDisabled_writesNothing() {
        Fixture f = new Fixture(false);
        AuditMessage r = run(f, pplTask(), true, null, 200, null);
        assertNull(r);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void onActionStarted_onlyForPplAction() {
        QueryCompletedAuditTaskListener listener = listener(new Fixture(true));
        assertNotNull(listener.onActionStarted(QueryCompletedAuditTaskListener.PPL_ACTION));
        assertNull(listener.onActionStarted("indices:data/read/search"));
        assertNull(listener.onActionStarted("cluster:admin/opensearch/ppl/explain"));
        assertNull(listener.onActionStarted(null));
    }

    @Test
    public void duration_coversTheTaskRunningTime() {
        final long startedNanosAgo = TimeUnit.SECONDS.toNanos(5);
        final Task task = new Task(
            1,
            "transport",
            QueryCompletedAuditTaskListener.PPL_ACTION,
            "PPL: " + QUERY,
            TaskId.EMPTY_TASK_ID,
            System.currentTimeMillis(),
            System.nanoTime() - startedNanosAgo,
            Map.of(),
            new ConcurrentHashMap<>(),
            new ArrayList<>()
        );
        AuditMessage r = run(new Fixture(true), task, true, null, 200, null);
        assertTrue((Long) r.getAsMap().get(AuditMessage.REQUEST_DURATION_MILLIS) >= 5000L);
    }

    @Test
    public void channelWriteWithoutCompletion_writesNothing() {
        Fixture f = new Fixture(true);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);
        new QueryCompletedAuditTaskListener(f.auditLog, mockClusterService(), threadPool);

        send(restContextWithChannel(f.tc, PATH), 200);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    private static Fixture fixtureWithResultCounts(int columnCount, int rowCount) {
        Fixture f = new Fixture(true);
        StringBuilder body = new StringBuilder("{\"schema\":[");
        for (int i = 0; i < columnCount; i++) {
            body.append(i == 0 ? "" : ",").append("{\"name\":\"c").append(i).append("\",\"type\":\"string\"}");
        }
        body.append("],\"datarows\":[");
        for (int i = 0; i < rowCount; i++) {
            body.append(i == 0 ? "" : ",").append("[]");
        }
        f.responseBody = body.append("],\"total\":").append(rowCount).append(",\"size\":").append(rowCount).append("}").toString();
        return f;
    }

    @Test
    public void success_recordsAuditResultSetFromTheResponseBody() {
        AuditMessage r = run(fixtureWithResultCounts(2, 3), pplTask(), true, null, 200, null);
        assertEquals(3, resultSet(r).get("row_count"));
        assertEquals(2, resultSet(r).get("column_count"));
    }

    @Test
    public void successEmptyResult_recordsZeroRowsAndColumnCount() {
        AuditMessage r = run(fixtureWithResultCounts(5, 0), pplTask(), true, null, 200, null);
        assertEquals(0, resultSet(r).get("row_count"));
        assertEquals(5, resultSet(r).get("column_count"));
    }

    @Test
    public void failure_omitsAuditResultSet() {
        AuditMessage r = run(
            fixtureWithResultCounts(2, 3),
            pplTask(),
            false,
            new WrappedQueryException(new IllegalArgumentException("boom")),
            500,
            null
        );
        assertNull(resultSet(r));
    }

    @Test
    public void successWithoutJdbcBody_omitsAuditResultSet() {
        AuditMessage r = run(new Fixture(true), pplTask(), true, null, 200, null);
        assertNull(resultSet(r));
    }

    private static QueryCompletedAuditTaskListener listener(Fixture f) {
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);
        return new QueryCompletedAuditTaskListener(f.auditLog, mockClusterService(), threadPool);
    }

    @Test
    public void secondChannelWriteWritesNothing() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        final RestAuditContext ctx = restContextWithChannel(f.tc, PATH);
        complete(l, task, TaskOutcome.SUCCESS);
        send(ctx, 200);
        send(ctx, 200);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    @Test
    public void cancelledTaskWritesExactlyOneRecord() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        CancellableTask task = cancelledPplTask("task cancelled by user");
        final RestAuditContext ctx = restContextWithChannel(f.tc, PATH);
        complete(l, task, TaskOutcome.failure(new WrappedQueryException(new RuntimeException("boom"))));
        send(ctx, 500);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    @Test
    public void failedWriteIsNotRetried() {
        Fixture f = new Fixture(true);
        doThrow(new RuntimeException("audit sink down")).when(f.auditLog).logQueryCompleted(any());
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        final RestAuditContext ctx = restContextWithChannel(f.tc, PATH);
        complete(l, task, TaskOutcome.SUCCESS);
        send(ctx, 200); // write throws and is swallowed
        send(ctx, 200);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    /** A real {@link AuditLogImpl} whose stored audit config is the given {@code audit} filter map. */
    static AuditLogImpl auditLogWithFilter(Map<String, Object> auditFilter) {
        return auditLogWithConfig(new AuditConfig(true, AuditConfig.Filter.from(auditFilter), null));
    }

    /** A real {@link AuditLogImpl} using the shipped config/audit.yml, with enable_query_completed set when non-null. */
    static AuditLogImpl auditLogFromShippedConfig(Boolean enableQueryCompleted) throws IOException {
        return auditLogFromShippedConfig(enableQueryCompleted, AbstractSecurityUnitTest.MOCK_POOL);
    }

    static AuditLogImpl auditLogFromShippedConfig(Boolean enableQueryCompleted, ThreadPool threadPool) throws IOException {
        final var mapper = DefaultObjectMapper.yamlMapper()
            .rebuild()
            .injectableValues(new InjectableValues.Std().addValue(Settings.class, Settings.EMPTY))
            .build();
        final String yaml = Files.readString(Path.of(SingleClusterTest.PROJECT_ROOT_RELATIVE_PATH, "config", "audit.yml"));
        final JsonNode config = mapper.readTree(yaml).required("config");
        if (enableQueryCompleted != null) {
            ((ObjectNode) config.required("audit")).put("enable_query_completed", enableQueryCompleted);
        }
        return auditLogWithConfig(mapper.treeToValue(config, AuditConfig.class), threadPool);
    }

    private static AuditLogImpl auditLogWithConfig(AuditConfig config) {
        return auditLogWithConfig(config, AbstractSecurityUnitTest.MOCK_POOL);
    }

    private static AuditLogImpl auditLogWithConfig(AuditConfig config, ThreadPool threadPool) {
        Settings settings = Settings.builder().put("plugins.security.audit.type", TestAuditlogImpl.class.getName()).build();
        AuditLogImpl auditLog = (AuditLogImpl) AuditTestUtils.createAuditLog(settings, null, null, threadPool, null, mockClusterService());
        auditLog.setConfig(config);
        TestAuditlogImpl.clear();
        return auditLog;
    }

    /** Drives one successful PPL query through the listener and returns the number of records the sink captured. */
    private static int recordsWritten(AuditLogImpl auditLog, String userName, String requestPath) {
        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        tc.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User(userName));
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(tc);

        QueryCompletedAuditTaskListener listener = new QueryCompletedAuditTaskListener(auditLog, mockClusterService(), threadPool);
        Task task = new TestPplTask(QUERY);
        final RestAuditContext ctx = requestPath == null ? null : restContextWithChannel(tc, requestPath);
        complete(listener, task, TaskOutcome.SUCCESS);
        if (ctx != null) {
            send(ctx, 200);
        }
        return TestAuditlogImpl.messages.size();
    }

    private static int recordsWithIgnoreRequests(List<String> ignoreRequests, String requestPath) {
        AuditLogImpl auditLog = auditLogWithFilter(
            Map.of("enable_query_completed", true, "disabled_categories", List.of(), "ignore_requests", ignoreRequests)
        );
        return recordsWritten(auditLog, "pplUser", requestPath);
    }

    @Test
    public void flagAloneWithNoDisabledCategoriesKey_writesOneRecord() {
        assertEquals(1, recordsWritten(auditLogWithFilter(Map.of("enable_query_completed", true)), "pplUser", PATH));
    }

    @Test
    public void queryCompletedInDisabledCategories_writesNoRecord() {
        AuditLogImpl auditLog = auditLogWithFilter(
            Map.of("enable_query_completed", true, "disabled_categories", List.of("QUERY_COMPLETED"))
        );
        assertEquals(0, recordsWritten(auditLog, "pplUser", PATH));
        assertNull(recordForRunWithoutRestRequest(auditLog));
    }

    @Test
    public void shippedAuditConfig_flagAbsent_writesNoRecord() throws IOException {
        assertEquals(0, recordsWritten(auditLogFromShippedConfig(null), "pplUser", PATH));
    }

    @Test
    public void storedConfigFlag_isNotOverwrittenByNodeDefaultOnReload() {
        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(SecuritySettings.AUDIT_ENABLE_QUERY_COMPLETED.getKey(), false)
            .build();
        AuditLogImpl auditLog = (AuditLogImpl) AuditTestUtils.createAuditLog(
            settings,
            null,
            null,
            AbstractSecurityUnitTest.MOCK_POOL,
            null,
            mockClusterService()
        );
        AuditConfig stored = new AuditConfig(
            true,
            AuditConfig.Filter.from(Map.of("enable_query_completed", true, "disabled_categories", List.of())),
            null
        );
        auditLog.setConfig(stored);
        auditLog.setConfig(stored);
        TestAuditlogImpl.clear();
        assertEquals(1, recordsWritten(auditLog, "pplUser", PATH));
    }

    @Test
    public void shippedAuditConfig_flagFalse_writesNoRecord() throws IOException {
        assertEquals(0, recordsWritten(auditLogFromShippedConfig(false), "pplUser", PATH));
    }

    @Test
    public void shippedAuditConfig_flagTrue_writesOneRecord() throws IOException {
        assertEquals(1, recordsWritten(auditLogFromShippedConfig(true), "pplUser", PATH));
    }

    @Test
    public void ignoreRequestsExactPath_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of("/_plugins/_ppl"), "/_plugins/_ppl"));
    }

    @Test
    public void ignoreRequestsWildcardPath_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of("/_plugins/_pp*"), PATH));
    }

    @Test
    public void ignoreRequestsNonMatchingPath_writesOneRecord() {
        assertEquals(1, recordsWithIgnoreRequests(List.of("/_plugins/_sql*"), PATH));
    }

    @Test
    public void ignoreRequestsTransportActionName_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of(QueryCompletedAuditTaskListener.PPL_ACTION), "/_plugins/_ppl"));
    }

    @Test
    public void ignoreRequestsActionMatchesWhenPathUnknown_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of(QueryCompletedAuditTaskListener.PPL_ACTION), null));
    }

    /** 2-arg gate off at completion leaves nothing pending, so no record is written even though the 4-arg gate is on. */
    @Test
    public void completionGateOff_leavesNothingAndWritesNoRecord() {
        Fixture f = new Fixture(true); // 4-arg gate (writeRecord) on
        when(f.auditLog.isQueryCompletedAuditEnabled(any(), anyBoolean())).thenReturn(false); // 2-arg (completion) gate off
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        final RestAuditContext ctx = restContextWithChannel(f.tc, PATH);
        complete(l, task, TaskOutcome.SUCCESS);
        send(ctx, 200);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    private static int recordsWithIgnoreUsers(List<String> ignoreUsers, String userName) {
        AuditLogImpl auditLog = auditLogWithFilter(
            Map.of("enable_query_completed", true, "disabled_categories", List.of(), "ignore_users", ignoreUsers)
        );
        return recordsWritten(auditLog, userName, PATH);
    }

    /** A PPL user in ignore_users gets no QUERY_COMPLETED record. */
    @Test
    public void ignoreUsersMatchingUser_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreUsers(List.of("pplUser"), "pplUser"));
    }

    @Test
    public void ignoreUsersNonMatchingUser_writesOneRecord() {
        assertEquals(1, recordsWithIgnoreUsers(List.of("ignoredUser"), "pplUser"));
    }

    /** A task with no description (a plain Task mock) gives no audit_request_body. */
    @Test
    public void taskWithoutDescription_omitsRequestBody() {
        AuditMessage r = run(new Fixture(true), pplTask(), true, null, 200, null);
        assertNotNull(r);
        assertNull(r.getAsMap().get(AuditMessage.REQUEST_BODY));
    }

    /** A PPL task with the given description. */
    static final class DescribedPplTask extends CancellableTask {
        DescribedPplTask(String description) {
            super(1, "transport", QueryCompletedAuditTaskListener.PPL_ACTION, description, TaskId.EMPTY_TASK_ID, Map.of());
        }

        @Override
        public boolean shouldCancelChildrenOnCancellation() {
            return false;
        }
    }

    private static Object requestBodyForDescription(Task task) {
        AuditMessage r = run(new Fixture(true), task, true, null, 200, null);
        assertNotNull(r);
        return r.getAsMap().get(AuditMessage.REQUEST_BODY);
    }

    // Pins sql's TransportPPLQueryRequest.getDescription() format: a sql change to it would fail here.
    @Test
    public void describedTask_queryTextFromDescription() {
        assertEquals(QUERY, requestBodyForDescription(new DescribedPplTask("PPL: " + QUERY)));
    }

    @Test
    public void describedTask_queryTextFromDescriptionWithQueryId() {
        assertEquals(QUERY, requestBodyForDescription(new DescribedPplTask("PPL [queryId=q-1]: " + QUERY)));
    }

    @Test
    public void plainTask_queryTextFromDescription() {
        Task task = new CancellableTask(
            1,
            "transport",
            QueryCompletedAuditTaskListener.PPL_ACTION,
            "PPL: " + QUERY,
            TaskId.EMPTY_TASK_ID,
            Map.of()
        ) {
            @Override
            public boolean shouldCancelChildrenOnCancellation() {
                return false;
            }
        };
        assertEquals(QUERY, requestBodyForDescription(task));
    }

    @Test
    public void describedTask_descriptionInAnotherFormat_omitsRequestBody() {
        assertNull(requestBodyForDescription(new DescribedPplTask("ppl query " + QUERY)));
        assertNull(requestBodyForDescription(new DescribedPplTask("PPL [queryId=q-1 " + QUERY)));
    }

    @Test
    public void queryIdHoldingTheSeparator_recordsTheWholeDescription() {
        final String description = "PPL [queryId=a]: x]: " + QUERY;
        assertEquals(description, requestBodyForDescription(new DescribedPplTask(description)));
    }

    /** With no channel to write it, the record is written at completion and nothing is left pending. */
    @Test
    public void restPathWithoutChannel_writesAtCompletion() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        RestAuditContext ctx = new RestAuditContext(PATH);
        f.tc.putTransient(RestAuditContext.TRANSIENT, ctx);
        complete(l, new TestPplTask(QUERY), TaskOutcome.SUCCESS);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
        send(ctx, 200);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
        assertEquals(200, f.captured.get().getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    /** With a channel, completion only leaves the record; the channel's write produces it. */
    @Test
    public void restPathWithChannel_leavesRecordForTheChannel() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        final RestAuditContext ctx = restContextWithChannel(f.tc, PATH);
        complete(l, new TestPplTask(QUERY), TaskOutcome.SUCCESS);
        verify(f.auditLog, never()).logQueryCompleted(any());
        send(ctx, 403);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
        assertEquals(403, f.captured.get().getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    /** A second PPL task completing in a context whose record is already pending is written at once, not dropped. */
    @Test
    public void secondCompletionInSameContext_writesAtCompletion() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        final RestAuditContext ctx = restContextWithChannel(f.tc, PATH);
        complete(l, new TestPplTask(QUERY), TaskOutcome.SUCCESS);
        complete(l, new TestPplTask(QUERY), TaskOutcome.SUCCESS);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
        send(ctx, 200);
        verify(f.auditLog, times(2)).logQueryCompleted(any());
    }

    private static void assertOneRecordForPath(String path) {
        Fixture f = new Fixture(true);
        assertNotNull(run(f, new TestPplTask(QUERY), true, null, 200, null, path));
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    @Test
    public void pplQueryPath_writesOneRecord() {
        assertOneRecordForPath("/_plugins/_ppl");
    }

    @Test
    public void pplQueryPathWithTrailingSlash_writesOneRecord() {
        assertOneRecordForPath("/_plugins/_ppl/");
    }

    @Test
    public void runWithoutRestRequest_writesRecordWithItsOriginAndNoRestFields() {
        TestAuditlogImpl.clear();
        AuditMessage record = recordForRunWithoutRestRequest(
            auditLogWithFilter(Map.of("enable_query_completed", true, "disabled_categories", List.of()))
        );
        assertNotNull(record);
        Map<String, Object> m = record.getAsMap();
        assertEquals(Origin.LOCAL, m.get(AuditMessage.ORIGIN));
        assertEquals("pluginUser", m.get(AuditMessage.REQUEST_EFFECTIVE_USER));
        assertEquals("success", m.get(AuditMessage.REQUEST_RESULT));
        assertNotNull(m.get(AuditMessage.REQUEST_DURATION_MILLIS));
        assertEquals(QUERY, m.get(AuditMessage.REQUEST_BODY));
        assertFalse(m.containsKey(AuditMessage.REST_REQUEST_METHOD));
        assertFalse(m.containsKey(AuditMessage.REST_REQUEST_PATH));
        assertFalse(m.containsKey(AuditMessage.REST_RESPONSE_STATUS));
        assertFalse(m.containsKey(AuditMessage.RESULT_SET));
    }

    @Test
    public void runWithoutRestRequest_isGatedByTheTransportSwitch() {
        TestAuditlogImpl.clear();
        assertNull(recordForRunWithoutRestRequest(auditLogWithFilter(Map.of("enable_query_completed", true, "enable_transport", false))));
    }

    @Test
    public void runWithoutRestRequest_isNotGatedByTheRestSwitch() {
        TestAuditlogImpl.clear();
        assertNotNull(recordForRunWithoutRestRequest(auditLogWithFilter(Map.of("enable_query_completed", true, "enable_rest", false))));
    }

    @Test
    public void restRequest_isGatedByTheRestSwitch() {
        assertEquals(0, recordsWritten(auditLogWithFilter(Map.of("enable_query_completed", true, "enable_rest", false)), "pplUser", PATH));
    }

    @Test
    public void runWithoutRestRequest_flagOff_writesNoRecord() {
        TestAuditlogImpl.clear();
        assertNull(recordForRunWithoutRestRequest(auditLogWithFilter(Map.of("disabled_categories", List.of()))));
    }

    /** A PPL query another plugin runs through a client, in a LOCAL-origin context with no REST request on the thread. */
    private static AuditMessage recordForRunWithoutRestRequest(AuditLogImpl auditLog) {
        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        tc.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("pluginUser"));
        tc.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, Origin.LOCAL.toString());
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(tc);
        QueryCompletedAuditTaskListener listener = new QueryCompletedAuditTaskListener(auditLog, mockClusterService(), threadPool);
        Task task = new DescribedPplTask("PPL: " + QUERY);
        // No channel: the record is written at completion.
        complete(listener, task, TaskOutcome.SUCCESS);
        return TestAuditlogImpl.messages.isEmpty() ? null : TestAuditlogImpl.messages.get(0);
    }

    private static void assertNothingPendingOrWrittenForPath(String path) {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        final RestAuditContext ctx = restContextWithChannel(f.tc, path);
        complete(l, task, TaskOutcome.SUCCESS);
        send(ctx, 200);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void explainPathWithTrailingSlash_runsTheQuery_writesOneRecord() {
        assertOneRecordForPath("/_plugins/_ppl/_explain/");
    }

    @Test
    public void grammarPathWithTrailingSlash_leavesAndWritesNothing() {
        assertNothingPendingOrWrittenForPath("/_plugins/_ppl/_grammar/");
    }

    @Test
    public void grammarPath_leavesAndWritesNothing() {
        assertNothingPendingOrWrittenForPath("/_plugins/_ppl/_grammar");
    }

    @Test
    public void explainPath_leavesAndWritesNothing() {
        assertNothingPendingOrWrittenForPath("/_plugins/_ppl/_explain");
    }
}
