/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestResponse;
import org.opensearch.rest.StreamingRestChannel;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit-tests {@link StatusCapturingRestChannel} in isolation: it records the literal
 * {@code RestResponse.status()} into {@link QueryCompletedAuditTaskListener#RESPONSE_STATUS_TRANSIENT} and
 * forwards the response unchanged.
 */
public class StatusCapturingRestChannelTest {

    private static Integer captured(ThreadContext tc) {
        return tc.getTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT);
    }

    /** The wrapper stamps the exact status the handler sent, then delegates the same response. */
    @Test
    public void capturesStatusAndForwardsResponse() {
        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        RestChannel delegate = mock(RestChannel.class);
        RestChannel wrapped = StatusCapturingRestChannel.wrap(delegate, tc);

        RestResponse response = new BytesRestResponse(RestStatus.TOO_MANY_REQUESTS, "application/json", "{}");
        wrapped.sendResponse(response);

        assertEquals(Integer.valueOf(429), captured(tc));
        verify(delegate).sendResponse(response);
    }

    /** 200 on success is captured verbatim, no special-casing. */
    @Test
    public void capturesOkStatus() {
        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        RestChannel wrapped = StatusCapturingRestChannel.wrap(mock(RestChannel.class), tc);
        wrapped.sendResponse(new BytesRestResponse(RestStatus.OK, "application/json", "{}"));
        assertEquals(Integer.valueOf(200), captured(tc));
    }

    /** A double send records only the first status and never throws on the duplicate transient key. */
    @Test
    public void recordsOnlyTheFirstStatus() {
        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        RestChannel wrapped = StatusCapturingRestChannel.wrap(mock(RestChannel.class), tc);
        wrapped.sendResponse(new BytesRestResponse(RestStatus.BAD_REQUEST, "application/json", "{}"));
        wrapped.sendResponse(new BytesRestResponse(RestStatus.INTERNAL_SERVER_ERROR, "application/json", "{}"));
        assertEquals(Integer.valueOf(400), captured(tc));
    }

    /** A streaming channel is returned unwrapped so streaming handlers that cast still work. */
    @Test
    public void streamingChannelIsNotWrapped() {
        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        StreamingRestChannel streaming = mock(StreamingRestChannel.class);
        RestChannel result = StatusCapturingRestChannel.wrap(streaming, tc);
        assertSame(streaming, result);
        assertNull(captured(tc));
    }

    // Literal transient keys (not the production constants) so these tests compile against the pre-change head.
    private static final String ROW_T = "_opendistro_security_ppl_row_count";
    private static final String COL_T = "_opendistro_security_ppl_column_count";

    private static final String JDBC = "{\"schema\":[{\"name\":\"a\",\"type\":\"string\"},{\"name\":\"b\",\"type\":\"string\"}],"
        + "\"datarows\":[[\"1\",\"2\"],[\"3\",\"4\"],[\"5\",\"6\"]],\"total\":3,\"size\":3}";
    private static final String JDBC_EMPTY = "{\"schema\":[{\"name\":\"a\",\"type\":\"string\"},{\"name\":\"b\",\"type\":\"string\"}],"
        + "\"datarows\":[],\"total\":0,\"size\":0}";

    private static ThreadContext send(String path, RestStatus status, String contentType, String body) {
        ThreadContext tc = new ThreadContext(Settings.EMPTY);
        RestChannel delegate = mock(RestChannel.class);
        RestRequest request = mock(RestRequest.class);
        when(request.path()).thenReturn(path);
        when(delegate.request()).thenReturn(request);
        StatusCapturingRestChannel.wrap(delegate, tc).sendResponse(new BytesRestResponse(status, contentType, body));
        return tc;
    }

    @Test
    public void pplJdbcSuccess_recordsRowAndColumnCounts() {
        ThreadContext tc = send("/_plugins/_ppl", RestStatus.OK, "application/json", JDBC);
        assertEquals(Integer.valueOf(3), tc.getTransient(ROW_T));
        assertEquals(Integer.valueOf(2), tc.getTransient(COL_T));
    }

    @Test
    public void pplJdbcEmptyResult_recordsZeroRowsAndKeepsColumns() {
        ThreadContext tc = send("/_plugins/_ppl", RestStatus.OK, "application/json", JDBC_EMPTY);
        assertEquals(Integer.valueOf(0), tc.getTransient(ROW_T));
        assertEquals(Integer.valueOf(2), tc.getTransient(COL_T));
    }

    @Test
    public void csvContentType_recordsNoCounts() {
        ThreadContext tc = send("/_plugins/_ppl", RestStatus.OK, "text/csv", "a,b\n1,2\n3,4");
        assertNull(tc.getTransient(ROW_T));
        assertNull(tc.getTransient(COL_T));
    }

    @Test
    public void explainPath_recordsNoCounts() {
        ThreadContext tc = send("/_plugins/_ppl/_explain", RestStatus.OK, "application/json", JDBC);
        assertNull(tc.getTransient(ROW_T));
        assertNull(tc.getTransient(COL_T));
    }

    @Test
    public void nonOkStatus_recordsNoCounts() {
        ThreadContext tc = send("/_plugins/_ppl", RestStatus.BAD_REQUEST, "application/json", JDBC);
        assertNull(tc.getTransient(ROW_T));
        assertNull(tc.getTransient(COL_T));
    }

    @Test
    public void nonPplPath_recordsNoCounts() {
        ThreadContext tc = send("/_plugins/_sql", RestStatus.OK, "application/json", JDBC);
        assertNull(tc.getTransient(ROW_T));
        assertNull(tc.getTransient(COL_T));
    }

    @Test
    public void malformedJson_recordsNoCountsAndDoesNotThrow() {
        ThreadContext tc = send("/_plugins/_ppl", RestStatus.OK, "application/json", "{\"schema\":[");
        assertNull(tc.getTransient(ROW_T));
        assertNull(tc.getTransient(COL_T));
    }

    @Test
    public void jsonWithoutSchemaOrDatarows_recordsNoCounts() {
        ThreadContext tc = send("/_plugins/_ppl", RestStatus.OK, "application/json", "{\"took\":5,\"hits\":{}}");
        assertNull(tc.getTransient(ROW_T));
        assertNull(tc.getTransient(COL_T));
    }

    // F6(d): the wrapper also stamps the request path, so the listener can match ignore_requests at record time.
    private static final String PATH_T = "_opendistro_security_ppl_response_path";

    @Test
    public void capturesRequestPathAlongsideStatus() {
        ThreadContext tc = send("/_plugins/_ppl", RestStatus.OK, "application/json", JDBC);
        assertEquals("/_plugins/_ppl", tc.getTransient(PATH_T));
    }

    /** The path is captured verbatim regardless of path, since status capture itself is path-agnostic. */
    @Test
    public void capturesRequestPathForNonPplPath() {
        ThreadContext tc = send("/_plugins/_sql", RestStatus.OK, "application/json", JDBC);
        assertEquals("/_plugins/_sql", tc.getTransient(PATH_T));
    }
}
