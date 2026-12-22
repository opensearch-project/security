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
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.tasks.TaskCancelledException;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.core.tasks.resourcetracker.TaskResourceUsage;
import org.opensearch.core.tasks.resourcetracker.ThreadResourceInfo;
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
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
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
 * matrix, status/path/count capture via transients, and the audit gate. Security has no sql
 * dependency, so a security-local {@link WrappedQueryException} models sql's cause-chained error and
 * a {@link TestPplTask} stands in for sql's PPLQueryTask (it exposes {@code getQueryInsightsQueryText}).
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

    /**
     * A PPL task exposing the query-text accessor the listener reflects, the cancel state, and configurable
     * resource-tracking data (a non-empty resourceStats map models tracking being active for the task).
     */
    static final class TestPplTask extends CancellableTask {
        private final String queryText;
        private final boolean tracking;
        private final long cpu;
        private final long mem;

        TestPplTask(String queryText) {
            this(queryText, false, 0L, 0L);
        }

        TestPplTask(String queryText, boolean tracking, long cpu, long mem) {
            super(1, "transport", QueryCompletedAuditTaskListener.PPL_ACTION, "PPL: " + queryText, TaskId.EMPTY_TASK_ID, Map.of());
            this.queryText = queryText;
            this.tracking = tracking;
            this.cpu = cpu;
            this.mem = mem;
        }

        public String getQueryInsightsQueryText() {
            return queryText;
        }

        @Override
        public boolean supportsResourceTracking() {
            return true;
        }

        @Override
        public Map<Long, List<ThreadResourceInfo>> getResourceStats() {
            return tracking ? Map.of(1L, List.<ThreadResourceInfo>of()) : Map.of();
        }

        @Override
        public TaskResourceUsage getTotalResourceStats() {
            return new TaskResourceUsage(cpu, mem);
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

    /** Context fixture: carries the optional workloadGroupId header and the captured record. */
    private static final class Fixture {
        final AuditLogImpl auditLog = mock(AuditLogImpl.class);
        final ThreadContext tc = new ThreadContext(Settings.EMPTY);
        final AtomicReference<AuditMessage> captured = new AtomicReference<>();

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
     * Drives the listener: the REST filter's request path is set, completion carries the outcome, then the channel's capture of status is
     * simulated, then response delivery writes the record (the real {@code TransportAction} ordering).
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

        if (path != null) {
            f.tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, path);
        }
        listener.onTaskCompleted(task, success ? TaskOutcome.SUCCESS : TaskOutcome.failure(failure));
        if (capturedStatus != null) {
            f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, capturedStatus);
        }
        listener.onTaskResponseDelivered(task);
        return f.captured.get();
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
    public void success_recordsResultStatusDurationAndReflectedFields() {
        AuditMessage r = run(new Fixture(true), new TestPplTask(QUERY), true, null, 200, null);
        assertNotNull(r);
        Map<String, Object> m = r.getAsMap();
        assertEquals("success", m.get(AuditMessage.REQUEST_RESULT));
        assertEquals(200, m.get(AuditMessage.REST_RESPONSE_STATUS));
        assertEquals(RestRequest.Method.POST, m.get(AuditMessage.REST_REQUEST_METHOD));
        assertNotNull(m.get(AuditMessage.REQUEST_DURATION_MILLIS));
        assertEquals(PATH, m.get(AuditMessage.REST_REQUEST_PATH));
        assertEquals(Origin.REST, m.get(AuditMessage.ORIGIN));
        // Reflected PPL query-text accessor must resolve: a sql method rename would null this and fail here.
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
        assertNull(wlm(r).get("resource_type"));
        assertNull(wlm(r).get("resource_limit"));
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
    public void gateDisabled_writesNothing() {
        Fixture f = new Fixture(false);
        AuditMessage r = run(f, pplTask(), true, null, 200, null);
        assertNull(r);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void nonPplAction_writesNothing() {
        Fixture f = new Fixture(true);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);
        QueryCompletedAuditTaskListener listener = new QueryCompletedAuditTaskListener(f.auditLog, mockClusterService(), threadPool);

        Task task = mock(Task.class);
        when(task.getAction()).thenReturn("indices:data/read/search");
        listener.onTaskCompleted(task, TaskOutcome.SUCCESS);
        listener.onTaskResponseDelivered(task);

        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void responseDeliveredWithoutCompletion_writesNothing() {
        Fixture f = new Fixture(true);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);
        QueryCompletedAuditTaskListener listener = new QueryCompletedAuditTaskListener(f.auditLog, mockClusterService(), threadPool);

        // No onTaskCompleted park: delivery alone must not write.
        listener.onTaskResponseDelivered(pplTask());
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    private static Fixture fixtureWithResultCounts(int columnCount, int rowCount) {
        Fixture f = new Fixture(true);
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESULT_COLUMN_COUNT_TRANSIENT, columnCount);
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESULT_ROW_COUNT_TRANSIENT, rowCount);
        return f;
    }

    @Test
    public void success_recordsAuditResultSetFromTransients() {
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
    public void successWithoutResultTransients_omitsAuditResultSet() {
        AuditMessage r = run(new Fixture(true), pplTask(), true, null, 200, null);
        assertNull(resultSet(r));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> taskStats(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get(AuditMessage.TASK_RESOURCE_STATS);
    }

    @Test
    public void success_withResourceTracking_recordsTaskResourceStats() {
        AuditMessage r = run(new Fixture(true), new TestPplTask(QUERY, true, 1234567L, 89012L), true, null, 200, null);
        assertEquals(Long.valueOf(1234567L), taskStats(r).get("cpu_time_in_nanos"));
        assertEquals(Long.valueOf(89012L), taskStats(r).get("memory_in_bytes"));
    }

    @Test
    public void resourceTrackingOff_omitsTaskResourceStats() {
        AuditMessage r = run(new Fixture(true), new TestPplTask(QUERY, false, 0L, 0L), true, null, 200, null);
        assertNull(taskStats(r));
    }

    @Test
    public void failure_withResourceTracking_recordsTaskResourceStats() {
        AuditMessage r = run(
            new Fixture(true),
            new TestPplTask(QUERY, true, 42L, 7L),
            false,
            new WrappedQueryException(new IllegalArgumentException("boom")),
            400,
            null
        );
        assertEquals(Long.valueOf(42L), taskStats(r).get("cpu_time_in_nanos"));
        assertEquals(Long.valueOf(7L), taskStats(r).get("memory_in_bytes"));
    }

    private static QueryCompletedAuditTaskListener listener(Fixture f) {
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);
        return new QueryCompletedAuditTaskListener(f.auditLog, mockClusterService(), threadPool);
    }

    @Test
    public void secondDeliveryWritesNothing() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        f.tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, PATH);
        l.onTaskCompleted(task, TaskOutcome.SUCCESS);
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        l.onTaskResponseDelivered(task);
        l.onTaskResponseDelivered(task);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    @Test
    public void cancelledTaskWritesExactlyOneRecord() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        CancellableTask task = cancelledPplTask("task cancelled by user");
        // A cancel fires onTaskCancelled (no-op here) and later onTaskCompleted; only completion+delivery writes.
        l.onTaskCancelled(task);
        f.tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, PATH);
        l.onTaskCompleted(task, TaskOutcome.failure(new WrappedQueryException(new RuntimeException("boom"))));
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 500);
        l.onTaskResponseDelivered(task);
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    @Test
    public void nullOutcome_parksNothing() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        f.tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, PATH);
        l.onTaskCompleted(task, null);
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        l.onTaskResponseDelivered(task);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void deliveryClearsParkedEntryEvenWhenWriteFails() {
        Fixture f = new Fixture(true);
        doThrow(new RuntimeException("audit sink down")).when(f.auditLog).logQueryCompleted(any());
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        f.tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, PATH);
        l.onTaskCompleted(task, TaskOutcome.SUCCESS);
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        l.onTaskResponseDelivered(task); // write throws, is swallowed; the parked entry is already removed
        l.onTaskResponseDelivered(task); // entry gone -> no second write attempt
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
        if (requestPath != null) {
            tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, requestPath);
        }
        listener.onTaskCompleted(task, TaskOutcome.SUCCESS);
        tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        listener.onTaskResponseDelivered(task);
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

    // --- F1: onTaskCompleted gates on the 2-arg audit-enabled check before reflecting or parking ---

    /** 2-arg gate off at completion parks nothing, so no record is written even though the 4-arg gate is on. */
    @Test
    public void completionGateOff_parksNothingAndWritesNoRecord() {
        Fixture f = new Fixture(true); // 4-arg gate (writeRecord) on
        when(f.auditLog.isQueryCompletedAuditEnabled(any(), anyBoolean())).thenReturn(false); // 2-arg (completion) gate off
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        f.tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, PATH);
        l.onTaskCompleted(task, TaskOutcome.SUCCESS);
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        l.onTaskResponseDelivered(task);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    // --- F6 coverage ---

    private static int recordsWithIgnoreUsers(List<String> ignoreUsers, String userName) {
        AuditLogImpl auditLog = auditLogWithFilter(
            Map.of("enable_query_completed", true, "disabled_categories", List.of(), "ignore_users", ignoreUsers)
        );
        return recordsWritten(auditLog, userName, PATH);
    }

    /** F6(a): a PPL user in ignore_users gets no QUERY_COMPLETED record. */
    @Test
    public void ignoreUsersMatchingUser_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreUsers(List.of("pplUser"), "pplUser"));
    }

    @Test
    public void ignoreUsersNonMatchingUser_writesOneRecord() {
        assertEquals(1, recordsWithIgnoreUsers(List.of("ignoredUser"), "pplUser"));
    }

    /** F6(b): when the query-text accessor is absent and the task has no description (a plain Task mock), audit_request_body is omitted. */
    @Test
    public void queryTextAccessorAbsent_omitsRequestBody() {
        AuditMessage r = run(new Fixture(true), pplTask(), true, null, 200, null);
        assertNotNull(r);
        assertNull(r.getAsMap().get(AuditMessage.REQUEST_BODY));
    }

    /** A PPL task built by another plugin's copy of the sql classes: a description, but no query text set on it. */
    static final class ForeignPplTask extends CancellableTask {
        ForeignPplTask(String description) {
            super(1, "transport", QueryCompletedAuditTaskListener.PPL_ACTION, description, TaskId.EMPTY_TASK_ID, Map.of());
        }

        public String getQueryInsightsQueryText() {
            return null;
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
    public void foreignTask_queryTextFromDescription() {
        assertEquals(QUERY, requestBodyForDescription(new ForeignPplTask("PPL: " + QUERY)));
    }

    @Test
    public void foreignTask_queryTextFromDescriptionWithQueryId() {
        assertEquals(QUERY, requestBodyForDescription(new ForeignPplTask("PPL [queryId=q-1]: " + QUERY)));
    }

    @Test
    public void taskWithoutAccessor_queryTextFromDescription() {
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
    public void foreignTask_descriptionInAnotherFormat_omitsRequestBody() {
        assertNull(requestBodyForDescription(new ForeignPplTask("ppl query " + QUERY)));
        assertNull(requestBodyForDescription(new ForeignPplTask("PPL [queryId=q-1 " + QUERY)));
    }

    @Test
    public void foreignTask_queryIdHoldingTheSeparator_omitsRequestBody() {
        assertNull(requestBodyForDescription(new ForeignPplTask("PPL [queryId=a]: x]: " + QUERY)));
    }

    private static Task pplTaskWithId(long id) {
        Task task = mock(Task.class);
        when(task.getAction()).thenReturn(QueryCompletedAuditTaskListener.PPL_ACTION);
        when(task.getId()).thenReturn(id);
        return task;
    }

    /** F6(c): the parked map is bounded; once MAX_PARKED_TASKS newer entries arrive, the eldest is evicted. */
    @Test
    public void parkedMapEvictsEldestWhenDeliveriesNeverFire() {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        Task eldest = pplTaskWithId(1L);
        l.onTaskCompleted(eldest, TaskOutcome.SUCCESS);
        for (int i = 0; i < QueryCompletedAuditTaskListener.MAX_PARKED_TASKS; i++) {
            l.onTaskCompleted(pplTaskWithId(1000L + i), TaskOutcome.SUCCESS);
        }
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        l.onTaskResponseDelivered(eldest); // the eldest entry was evicted -> nothing to write
        verify(f.auditLog, never()).logQueryCompleted(any());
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
        // Present on purpose: a client-run record must not copy them even when the context carries them.
        tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        tc.putTransient(QueryCompletedAuditTaskListener.RESULT_ROW_COUNT_TRANSIENT, 3);
        tc.putTransient(QueryCompletedAuditTaskListener.RESULT_COLUMN_COUNT_TRANSIENT, 2);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(tc);
        QueryCompletedAuditTaskListener listener = new QueryCompletedAuditTaskListener(auditLog, mockClusterService(), threadPool);
        Task task = new ForeignPplTask("PPL: " + QUERY);
        listener.onTaskCompleted(task, TaskOutcome.SUCCESS);
        listener.onTaskResponseDelivered(task);
        return TestAuditlogImpl.messages.isEmpty() ? null : TestAuditlogImpl.messages.get(0);
    }

    private static void assertNothingParkedOrWrittenForPath(String path) {
        Fixture f = new Fixture(true);
        QueryCompletedAuditTaskListener l = listener(f);
        Task task = new TestPplTask(QUERY);
        f.tc.putTransient(QueryCompletedAuditTaskListener.REQUEST_PATH_TRANSIENT, path);
        l.onTaskCompleted(task, TaskOutcome.SUCCESS);
        assertFalse(l.isParked(task.getId()));
        f.tc.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, 200);
        l.onTaskResponseDelivered(task);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void explainPathWithTrailingSlash_runsTheQuery_writesOneRecord() {
        assertOneRecordForPath("/_plugins/_ppl/_explain/");
    }

    @Test
    public void grammarPathWithTrailingSlash_parksAndWritesNothing() {
        assertNothingParkedOrWrittenForPath("/_plugins/_ppl/_grammar/");
    }

    @Test
    public void grammarPath_parksAndWritesNothing() {
        assertNothingParkedOrWrittenForPath("/_plugins/_ppl/_grammar");
    }

    @Test
    public void explainPath_parksAndWritesNothing() {
        assertNothingParkedOrWrittenForPath("/_plugins/_ppl/_explain");
    }
}
