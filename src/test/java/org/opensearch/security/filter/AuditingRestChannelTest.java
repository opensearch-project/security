/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestResponse;
import org.opensearch.rest.StreamingRestChannel;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.tasks.Task;
import org.opensearch.tasks.TaskOutcome;
import org.opensearch.threadpool.ThreadPool;

import org.mockito.InOrder;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link AuditingRestChannel} and the QUERY_COMPLETED record it writes through the request's
 * {@link RestAuditContext}.
 */
public class AuditingRestChannelTest {

    private static final String PATH = "/_plugins/_ppl";
    private static final String JSON = "application/json; charset=UTF-8";

    @Test
    public void capturesStatusAndForwardsResponse() {
        RestAuditContext context = new RestAuditContext(PATH);
        RestChannel delegate = mock(RestChannel.class);
        RestChannel wrapped = AuditingRestChannel.wrap(delegate, context);

        RestResponse response = new BytesRestResponse(RestStatus.TOO_MANY_REQUESTS, JSON, "{}");
        wrapped.sendResponse(response);

        assertEquals(429, context.responseStatus());
        verify(delegate).sendResponse(response);
    }

    @Test
    public void recordsOnlyTheFirstStatus() {
        RestAuditContext context = new RestAuditContext(PATH);
        RestChannel wrapped = AuditingRestChannel.wrap(mock(RestChannel.class), context);
        wrapped.sendResponse(new BytesRestResponse(RestStatus.BAD_REQUEST, JSON, "{}"));
        wrapped.sendResponse(new BytesRestResponse(RestStatus.INTERNAL_SERVER_ERROR, JSON, "{}"));
        assertEquals(400, context.responseStatus());
    }

    @Test
    public void streamingChannelIsNotWrappedAndTakesNoAuditor() {
        RestAuditContext context = new RestAuditContext(PATH);
        StreamingRestChannel streaming = mock(StreamingRestChannel.class);
        assertSame(streaming, AuditingRestChannel.wrap(streaming, context));
        assertFalse(context.setResponseAuditor(mock(RestAuditContext.ResponseAuditor.class)));
    }

    @Test
    public void auditorSeesTheResponseBeforeTheDelegateAndIsCalledOnceAfter() {
        RestAuditContext context = new RestAuditContext(PATH);
        RestChannel delegate = mock(RestChannel.class);
        RestChannel wrapped = AuditingRestChannel.wrap(delegate, context);
        RestAuditContext.ResponseAuditor auditor = mock(RestAuditContext.ResponseAuditor.class);
        context.setResponseAuditor(auditor);

        RestResponse response = new BytesRestResponse(RestStatus.OK, JSON, "{}");
        wrapped.sendResponse(response);
        wrapped.sendResponse(response);

        InOrder order = inOrder(auditor, delegate);
        order.verify(auditor).onResponse(response);
        order.verify(delegate).sendResponse(response);
        order.verify(auditor).afterResponseSent();
        verify(auditor, times(1)).onResponse(any());
        verify(auditor, times(1)).afterResponseSent();
    }

    @Test
    public void failingAuditorDoesNotStopTheResponse() {
        RestAuditContext context = new RestAuditContext(PATH);
        RestChannel delegate = mock(RestChannel.class);
        RestChannel wrapped = AuditingRestChannel.wrap(delegate, context);
        RestAuditContext.ResponseAuditor auditor = mock(RestAuditContext.ResponseAuditor.class);
        doThrow(new IllegalStateException("boom")).when(auditor).onResponse(any());
        doThrow(new IllegalStateException("boom")).when(auditor).afterResponseSent();
        context.setResponseAuditor(auditor);

        RestResponse response = new BytesRestResponse(RestStatus.OK, JSON, "{}");
        wrapped.sendResponse(response);
        verify(delegate).sendResponse(response);
    }

    private static final String JDBC = "{\"schema\":[{\"name\":\"a\",\"type\":\"string\"},{\"name\":\"b\",\"type\":\"string\"}],"
        + "\"datarows\":[[\"1\",\"2\"],[\"3\",\"4\"],[\"5\",\"6\"]],\"total\":3,\"size\":3}";
    private static final String JDBC_EMPTY = "{\"schema\":[{\"name\":\"a\",\"type\":\"string\"},{\"name\":\"b\",\"type\":\"string\"}],"
        + "\"datarows\":[],\"total\":0,\"size\":0}";

    private static final class RecordFixture {
        final ThreadContext tc = new ThreadContext(Settings.EMPTY);
        final AuditLogImpl auditLog = mock(AuditLogImpl.class);
        final List<AuditMessage> written = new ArrayList<>();
        final RestChannel delegate = mock(RestChannel.class);
        final QueryCompletedAuditTaskListener listener;
        final RestAuditContext context;

        RecordFixture(String path) {
            when(auditLog.isQueryCompletedAuditEnabled(any(), anyBoolean())).thenReturn(true);
            when(auditLog.isQueryCompletedAuditEnabled(any(), anyBoolean(), any(), any())).thenReturn(true);
            doAnswer(inv -> written.add(inv.getArgument(0))).when(auditLog).logQueryCompleted(any());
            ThreadPool threadPool = mock(ThreadPool.class);
            when(threadPool.getThreadContext()).thenReturn(tc);
            ClusterService clusterService = mock(ClusterService.class);
            DiscoveryNode node = mock(DiscoveryNode.class);
            when(clusterService.localNode()).thenReturn(node);
            when(clusterService.getClusterName()).thenReturn(new ClusterName("test"));
            listener = new QueryCompletedAuditTaskListener(auditLog, clusterService, threadPool);
            context = new RestAuditContext(path);
            tc.putTransient(RestAuditContext.TRANSIENT, context);
        }

        RecordFixture() {
            this(PATH);
        }

        void completeTask() {
            Task task = mock(Task.class);
            when(task.getAction()).thenReturn(QueryCompletedAuditTaskListener.PPL_ACTION);
            QueryCompletedAuditTaskListenerTest.complete(listener, task, TaskOutcome.SUCCESS);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> resultSetAfterSend(String path, RestStatus status, String contentType, String body) {
        RecordFixture f = new RecordFixture(path);
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        f.completeTask();
        wrapped.sendResponse(new BytesRestResponse(status, contentType, body));
        assertEquals(1, f.written.size());
        return (Map<String, Object>) f.written.get(0).getAsMap().get(AuditMessage.RESULT_SET);
    }

    @Test
    public void pplJdbcSuccess_recordsRowAndColumnCounts() {
        Map<String, Object> rs = resultSetAfterSend(PATH, RestStatus.OK, JSON, JDBC);
        assertEquals(3, rs.get("row_count"));
        assertEquals(2, rs.get("column_count"));
    }

    @Test
    public void pplJdbcEmptyResult_recordsZeroRowsAndKeepsColumns() {
        Map<String, Object> rs = resultSetAfterSend(PATH, RestStatus.OK, JSON, JDBC_EMPTY);
        assertEquals(0, rs.get("row_count"));
        assertEquals(2, rs.get("column_count"));
    }

    @Test
    public void csvContentType_recordsNoCounts() {
        assertNull(resultSetAfterSend(PATH, RestStatus.OK, "text/csv", "a,b\n1,2\n3,4"));
    }

    @Test
    public void explainPathWithTrailingSlash_recordsCounts() {
        assertEquals(3, resultSetAfterSend("/_plugins/_ppl/_explain/", RestStatus.OK, JSON, JDBC).get("row_count"));
    }

    @Test
    public void otherPplPrefixedRoute_recordsNoCounts() {
        assertNull(resultSetAfterSend("/_plugins/_ppl/stats", RestStatus.OK, JSON, JDBC));
    }

    @Test
    public void nonOkStatus_recordsNoCounts() {
        RecordFixture f = new RecordFixture();
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        f.completeTask();
        wrapped.sendResponse(new BytesRestResponse(RestStatus.ACCEPTED, JSON, JDBC));
        assertNull(f.written.get(0).getAsMap().get(AuditMessage.RESULT_SET));
    }

    @Test
    public void malformedJson_recordsNoCountsAndDoesNotThrow() {
        assertNull(resultSetAfterSend(PATH, RestStatus.OK, JSON, "{\"schema\":["));
    }

    @Test
    public void jsonWithoutSchemaOrDatarows_recordsNoCounts() {
        assertNull(resultSetAfterSend(PATH, RestStatus.OK, JSON, "{\"took\":5,\"hits\":{}}"));
    }

    /** The record is written once, after the wrapped channel sent the response, with the status the client got. */
    @Test
    public void writesTheRecordAfterTheDelegateSends() {
        RecordFixture f = new RecordFixture();
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        f.completeTask();
        verify(f.auditLog, never()).logQueryCompleted(any());

        RestResponse response = new BytesRestResponse(RestStatus.TOO_MANY_REQUESTS, JSON, "{}");
        wrapped.sendResponse(response);

        InOrder order = inOrder(f.delegate, f.auditLog);
        order.verify(f.delegate).sendResponse(response);
        order.verify(f.auditLog).logQueryCompleted(any());
        assertEquals(1, f.written.size());
        assertEquals(429, f.written.get(0).getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    @Test
    public void secondSendWritesNoSecondRecord() {
        RecordFixture f = new RecordFixture();
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        f.completeTask();
        wrapped.sendResponse(new BytesRestResponse(RestStatus.BAD_REQUEST, JSON, "{}"));
        wrapped.sendResponse(new BytesRestResponse(RestStatus.INTERNAL_SERVER_ERROR, JSON, "{}"));
        verify(f.auditLog, times(1)).logQueryCompleted(any());
        assertEquals(400, f.written.get(0).getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    /** A delegate that throws still gets the record written, and its exception reaches the caller. */
    @Test
    public void delegateFailureStillWritesTheRecord() {
        RecordFixture f = new RecordFixture();
        doThrow(new IllegalStateException("channel closed")).when(f.delegate).sendResponse(any());
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        f.completeTask();
        assertThrows(IllegalStateException.class, () -> wrapped.sendResponse(new BytesRestResponse(RestStatus.OK, JSON, "{}")));
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    /** A send with no completed task, such as an error sent before the PPL action ran, writes nothing. */
    @Test
    public void sendWithoutCompletionWritesNothing() {
        RecordFixture f = new RecordFixture();
        AuditingRestChannel.wrap(f.delegate, f.context).sendResponse(new BytesRestResponse(RestStatus.BAD_REQUEST, JSON, "{}"));
        verify(f.auditLog, never()).logQueryCompleted(any());
    }

    /** An unwrapped streaming channel leaves no channel on the context, so the listener writes the record at completion. */
    @Test
    public void streamingChannel_recordIsWrittenAtCompletion() {
        RecordFixture f = new RecordFixture();
        AuditingRestChannel.wrap(mock(StreamingRestChannel.class), f.context);
        f.completeTask();
        verify(f.auditLog, times(1)).logQueryCompleted(any());
    }

    /** A completion after the response went out still writes one record, with the status that was sent. */
    @Test
    public void completionAfterTheSend_writesOneRecordWithTheSentStatus() {
        RecordFixture f = new RecordFixture();
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        wrapped.sendResponse(new BytesRestResponse(RestStatus.TOO_MANY_REQUESTS, JSON, "{}"));
        verify(f.auditLog, never()).logQueryCompleted(any());
        f.completeTask();
        assertEquals(1, f.written.size());
        assertEquals(429, f.written.get(0).getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    /** The channel keeps its own reference to the context, so a ThreadContext stashed before the send does not hide the record. */
    @Test
    public void contextStashedBeforeTheSend_stillWritesTheRecord() {
        RecordFixture f = new RecordFixture();
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        f.completeTask();
        try (ThreadContext.StoredContext ignored = f.tc.stashContext()) {
            assertNull(RestAuditContext.current(f.tc));
            wrapped.sendResponse(new BytesRestResponse(RestStatus.OK, JSON, JDBC));
        }
        assertEquals(1, f.written.size());
        assertEquals(200, f.written.get(0).getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }

    /** The task completes on a thread that carries the request's context; the channel sends on another thread. */
    @Test
    public void completionOnAnotherThread_isSeenByTheChannel() throws Exception {
        RecordFixture f = new RecordFixture();
        RestChannel wrapped = AuditingRestChannel.wrap(f.delegate, f.context);
        AtomicReference<RestAuditContext> seenOnWorker = new AtomicReference<>();
        Thread worker = new Thread(f.tc.preserveContext(() -> {
            seenOnWorker.set(RestAuditContext.current(f.tc));
            f.completeTask();
        }));
        worker.start();
        worker.join();
        assertSame(f.context, seenOnWorker.get());
        verify(f.auditLog, never()).logQueryCompleted(any());

        wrapped.sendResponse(new BytesRestResponse(RestStatus.TOO_MANY_REQUESTS, JSON, "{}"));
        assertEquals(1, f.written.size());
        assertEquals(429, f.written.get(0).getAsMap().get(AuditMessage.REST_RESPONSE_STATUS));
    }
}
