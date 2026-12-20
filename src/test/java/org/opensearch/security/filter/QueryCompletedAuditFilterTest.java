/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.action.support.ActionFilterChain;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.tasks.TaskCancelledException;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.core.tasks.resourcetracker.TaskResourceUsage;
import org.opensearch.core.tasks.resourcetracker.ThreadResourceInfo;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.auditlog.AuditTestUtils;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.auditlog.integration.TestAuditlogImpl;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.test.AbstractSecurityUnitTest;
import org.opensearch.security.user.User;
import org.opensearch.tasks.CancellableTask;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.wlm.WorkloadGroupTask;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link QueryCompletedAuditFilter}: record shape, the failure classification matrix,
 * status capture, and the audit gate. Security has no sql dependency, so a security-local
 * {@link WrappedQueryException} models sql's cause-chained error and a stand-in request is used.
 */
public class QueryCompletedAuditFilterTest {

    /** Stands in for sql's cause-chaining error wrapper; carries a message and chains a cause. */
    static final class WrappedQueryException extends RuntimeException {
        WrappedQueryException(Throwable cause) {
            super(cause == null ? null : cause.getMessage(), cause);
        }
    }

    /** A minimal PPL transport request the filter reflects getRequest()/getPath() off. */
    static final class TestPplRequest extends ActionRequest {
        static final String QUERY = "source=t | head 1";
        static final String PATH = "/_plugins/_ppl";

        public String getRequest() {
            return QUERY;
        }

        public String getPath() {
            return PATH;
        }

        @Override
        public ActionRequestValidationException validate() {
            return null;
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

    /** Context fixture: carries the optional workloadGroupId header and the captured client status. */
    private static final class Fixture {
        final AuditLogImpl auditLog = mock(AuditLogImpl.class);
        final ThreadContext tc = new ThreadContext(Settings.EMPTY);
        final AtomicReference<AuditMessage> captured = new AtomicReference<>();

        Fixture(boolean auditEnabled) {
            when(auditLog.isQueryCompletedAuditEnabled(any(), any())).thenReturn(auditEnabled);
            when(auditLog.isQueryCompletedAuditEnabled(any(), any(), any(), any())).thenReturn(auditEnabled);
            doAnswer(inv -> {
                captured.set(inv.getArgument(0));
                return null;
            }).when(auditLog).logQueryCompleted(any());
        }
    }

    @SuppressWarnings("unchecked")
    private static AuditMessage run(
        Fixture f,
        Task task,
        boolean success,
        Exception failure,
        Integer capturedStatus,
        String workloadGroupId
    ) {
        if (workloadGroupId != null) {
            f.tc.putHeader(WorkloadGroupTask.WORKLOAD_GROUP_ID_HEADER, workloadGroupId);
        }
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);

        QueryCompletedAuditFilter filter = new QueryCompletedAuditFilter(f.auditLog, mockClusterService(), threadPool);

        ActionListener<ActionResponse> downstream = mock(ActionListener.class);
        ActionFilterChain<TestPplRequest, ActionResponse> chain = mock(ActionFilterChain.class);
        doAnswer(inv -> {
            // The synchronous channel send stamps the status before the listener returns.
            if (capturedStatus != null) {
                f.tc.putTransient(QueryCompletedAuditFilter.RESPONSE_STATUS_TRANSIENT, capturedStatus);
            }
            ActionListener<ActionResponse> wrapped = inv.getArgument(3);
            if (success) {
                wrapped.onResponse(mock(ActionResponse.class));
            } else {
                wrapped.onFailure(failure);
            }
            return null;
        }).when(chain).proceed(any(), any(), any(), any());

        filter.apply(task, QueryCompletedAuditFilter.PPL_ACTION, new TestPplRequest(), null, downstream, chain);
        return f.captured.get();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> failureDetails(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get(AuditMessage.REQUEST_FAILURE_DETAILS);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> wlm(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get(AuditMessage.QUERY_WLM);
    }

    private static CancellableTask cancelledTask(String reason) {
        CancellableTask task = mock(CancellableTask.class);
        when(task.isCancelled()).thenReturn(true);
        when(task.getReasonCancelled()).thenReturn(reason);
        return task;
    }

    @Test
    public void success_recordsResultStatusDurationAndReflectedFields() {
        AuditMessage r = run(new Fixture(true), mock(Task.class), true, null, 200, null);
        assertNotNull(r);
        Map<String, Object> m = r.getAsMap();
        assertEquals("success", m.get(AuditMessage.REQUEST_RESULT));
        assertEquals(200, m.get(AuditMessage.REST_RESPONSE_STATUS));
        assertEquals(RestRequest.Method.POST, m.get(AuditMessage.REST_REQUEST_METHOD));
        assertNotNull(m.get(AuditMessage.REQUEST_DURATION_MILLIS));
        // Reflected PPL accessors must resolve: a sql method rename would null these and fail here.
        assertEquals(TestPplRequest.PATH, m.get(AuditMessage.REST_REQUEST_PATH));
        assertEquals(TestPplRequest.QUERY, m.get(AuditMessage.REQUEST_BODY));
    }

    @Test
    public void failure_securityDenial() {
        AuditMessage r = run(
            new Fixture(true),
            mock(Task.class),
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
            mock(Task.class),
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
            mock(Task.class),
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
        AuditMessage r = run(new Fixture(true), mock(Task.class), false, new TaskCancelledException("cancelled"), 500, null);
        assertEquals("cancelled", failureDetails(r).get("type"));
        assertEquals("unknown", failureDetails(r).get("source"));
    }

    @Test
    public void failure_timeout_fromCancelReasonPrefix() {
        AuditMessage r = run(
            new Fixture(true),
            cancelledTask("Query execution timed out after 30000ms"),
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
            cancelledTask("task cancelled by user"),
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
            mock(Task.class),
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
        AuditMessage r = run(f, mock(Task.class), true, null, 200, null);
        assertNull(r);
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void nonPplAction_passesThroughWithoutRecording() {
        Fixture f = new Fixture(true);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);
        QueryCompletedAuditFilter filter = new QueryCompletedAuditFilter(f.auditLog, mockClusterService(), threadPool);

        @SuppressWarnings("unchecked")
        ActionFilterChain<ActionRequest, ActionResponse> chain = mock(ActionFilterChain.class);
        AtomicReference<Boolean> proceeded = new AtomicReference<>(false);
        doAnswer(inv -> {
            proceeded.set(true);
            return null;
        }).when(chain).proceed(any(), any(), any(), any());

        @SuppressWarnings("unchecked")
        ActionListener<ActionResponse> listener = mock(ActionListener.class);
        filter.apply(mock(Task.class), "indices:data/read/search", mock(ActionRequest.class), null, listener, chain);

        assertTrue(proceeded.get());
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void orderIsImmediatelyAfterSecurityFilter() {
        QueryCompletedAuditFilter filter = new QueryCompletedAuditFilter(
            mock(AuditLogImpl.class),
            mockClusterService(),
            mock(ThreadPool.class)
        );
        assertEquals(Integer.MIN_VALUE + 1, filter.order());
    }

    /** A PPL request whose reflected getPath() returns the configured value (null allowed). */
    static final class PathPplRequest extends ActionRequest {
        private final String path;

        PathPplRequest(String path) {
            this.path = path;
        }

        public String getRequest() {
            return "source=t | head 1";
        }

        public String getPath() {
            return path;
        }

        @Override
        public ActionRequestValidationException validate() {
            return null;
        }
    }

    /**
     * Drives the filter end-to-end against a real {@link AuditLogImpl} (QUERY_COMPLETED enabled) with the
     * given {@code ignore_requests} patterns, and returns the number of records the audit sink captured.
     */
    @SuppressWarnings("unchecked")
    private static int recordsWithIgnoreRequests(List<String> ignoreRequests, String requestPath) {
        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .putList(ConfigConstants.SECURITY_AUDIT_CONFIG_DISABLED_CATEGORIES, "NONE")
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_REQUESTS, ignoreRequests)
            .build();
        AuditLogImpl auditLog = (AuditLogImpl) AuditTestUtils.createAuditLog(
            settings,
            null,
            null,
            AbstractSecurityUnitTest.MOCK_POOL,
            null,
            mockClusterService()
        );
        TestAuditlogImpl.clear();

        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        tc.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("pplUser"));
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(tc);

        QueryCompletedAuditFilter filter = new QueryCompletedAuditFilter(auditLog, mockClusterService(), threadPool);
        ActionListener<ActionResponse> downstream = mock(ActionListener.class);
        ActionFilterChain<PathPplRequest, ActionResponse> chain = mock(ActionFilterChain.class);
        doAnswer(inv -> {
            tc.putTransient(QueryCompletedAuditFilter.RESPONSE_STATUS_TRANSIENT, 200);
            ActionListener<ActionResponse> wrapped = inv.getArgument(3);
            wrapped.onResponse(mock(ActionResponse.class));
            return null;
        }).when(chain).proceed(any(), any(), any(), any());

        filter.apply(mock(Task.class), QueryCompletedAuditFilter.PPL_ACTION, new PathPplRequest(requestPath), null, downstream, chain);
        return TestAuditlogImpl.messages.size();
    }

    @Test
    public void ignoreRequestsExactPath_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of("/_plugins/_ppl"), "/_plugins/_ppl"));
    }

    @Test
    public void ignoreRequestsWildcardPath_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of("/_plugins/_ppl*"), "/_plugins/_ppl/explain"));
    }

    @Test
    public void ignoreRequestsNonMatchingPath_writesOneRecord() {
        assertEquals(1, recordsWithIgnoreRequests(List.of("/_plugins/_ppl*"), "/_plugins/_sql"));
    }

    @Test
    public void ignoreRequestsTransportActionName_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of(QueryCompletedAuditFilter.PPL_ACTION), "/_plugins/_ppl"));
    }

    @Test
    public void ignoreRequestsActionMatchesWhenPathUnknown_writesNoRecord() {
        assertEquals(0, recordsWithIgnoreRequests(List.of(QueryCompletedAuditFilter.PPL_ACTION), null));
    }

    // Literal transient keys / field name so these tests compile against the pre-change head.
    private static Fixture fixtureWithResultCounts(int columnCount, int rowCount) {
        Fixture f = new Fixture(true);
        f.tc.putTransient("_opendistro_security_ppl_column_count", columnCount);
        f.tc.putTransient("_opendistro_security_ppl_row_count", rowCount);
        return f;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> resultSet(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get("audit_result_set");
    }

    @Test
    public void success_recordsAuditResultSetFromTransients() {
        AuditMessage r = run(fixtureWithResultCounts(2, 3), mock(Task.class), true, null, 200, null);
        assertEquals(3, resultSet(r).get("row_count"));
        assertEquals(2, resultSet(r).get("column_count"));
    }

    @Test
    public void successEmptyResult_recordsZeroRowsAndColumnCount() {
        AuditMessage r = run(fixtureWithResultCounts(5, 0), mock(Task.class), true, null, 200, null);
        assertEquals(0, resultSet(r).get("row_count"));
        assertEquals(5, resultSet(r).get("column_count"));
    }

    @Test
    public void failure_omitsAuditResultSet() {
        AuditMessage r = run(
            fixtureWithResultCounts(2, 3),
            mock(Task.class),
            false,
            new WrappedQueryException(new IllegalArgumentException("boom")),
            500,
            null
        );
        assertNull(resultSet(r));
    }

    @Test
    public void successWithoutResultTransients_omitsAuditResultSet() {
        AuditMessage r = run(new Fixture(true), mock(Task.class), true, null, 200, null);
        assertNull(resultSet(r));
    }

    // A non-empty resourceStats map models resource tracking being active for the task.
    static final class TestPplTask extends CancellableTask {
        private final boolean tracking;
        private final long cpu;
        private final long mem;

        TestPplTask(boolean tracking, long cpu, long mem) {
            super(1, "transport", QueryCompletedAuditFilter.PPL_ACTION, "PPL", TaskId.EMPTY_TASK_ID, Map.of());
            this.tracking = tracking;
            this.cpu = cpu;
            this.mem = mem;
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

    @SuppressWarnings("unchecked")
    private static Map<String, Object> taskStats(AuditMessage m) {
        return (Map<String, Object>) m.getAsMap().get("audit_task_resource_stats");
    }

    @Test
    public void success_withResourceTracking_recordsTaskResourceStats() {
        AuditMessage r = run(new Fixture(true), new TestPplTask(true, 1234567L, 89012L), true, null, 200, null);
        assertEquals(Long.valueOf(1234567L), taskStats(r).get("cpu_time_in_nanos"));
        assertEquals(Long.valueOf(89012L), taskStats(r).get("memory_in_bytes"));
    }

    @Test
    public void failure_withResourceTracking_recordsTaskResourceStats() {
        AuditMessage r = run(
            new Fixture(true),
            new TestPplTask(true, 42L, 99L),
            false,
            new WrappedQueryException(new IllegalArgumentException("boom")),
            500,
            null
        );
        assertEquals(Long.valueOf(42L), taskStats(r).get("cpu_time_in_nanos"));
        assertEquals(Long.valueOf(99L), taskStats(r).get("memory_in_bytes"));
    }

    @Test
    public void resourceTrackingOff_omitsTaskResourceStats() {
        AuditMessage r = run(new Fixture(true), new TestPplTask(false, 0L, 0L), true, null, 200, null);
        assertNull(taskStats(r));
    }

    /** Counts its reflected-accessor calls so a test can prove reflection was skipped. */
    static final class CountingPplRequest extends ActionRequest {
        final AtomicInteger getRequestCalls = new AtomicInteger();
        final AtomicInteger getPathCalls = new AtomicInteger();

        public String getRequest() {
            getRequestCalls.incrementAndGet();
            return "source=t | head 1";
        }

        public String getPath() {
            getPathCalls.incrementAndGet();
            return "/_plugins/_ppl";
        }

        @Override
        public ActionRequestValidationException validate() {
            return null;
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void categoryOff_proceedsWithOriginalListenerAndSkipsReflection() {
        Fixture f = new Fixture(false);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(f.tc);
        QueryCompletedAuditFilter filter = new QueryCompletedAuditFilter(f.auditLog, mockClusterService(), threadPool);

        ActionListener<ActionResponse> downstream = mock(ActionListener.class);
        AtomicReference<ActionListener<ActionResponse>> proceeded = new AtomicReference<>();
        ActionFilterChain<CountingPplRequest, ActionResponse> chain = mock(ActionFilterChain.class);
        doAnswer(inv -> {
            proceeded.set(inv.getArgument(3));
            return null;
        }).when(chain).proceed(any(), any(), any(), any());

        CountingPplRequest request = new CountingPplRequest();
        filter.apply(mock(Task.class), QueryCompletedAuditFilter.PPL_ACTION, request, null, downstream, chain);

        assertSame(downstream, proceeded.get());
        assertEquals(0, request.getRequestCalls.get());
        assertEquals(0, request.getPathCalls.get());
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    @Test
    public void success_withNullTask_writesRecordWithoutTaskStats() {
        AuditMessage r = run(new Fixture(true), null, true, null, 200, null);
        assertNotNull(r);
        assertNull(taskStats(r));
    }
}
