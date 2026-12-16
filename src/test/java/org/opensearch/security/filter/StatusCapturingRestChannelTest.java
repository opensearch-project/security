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
import org.opensearch.rest.RestResponse;
import org.opensearch.rest.StreamingRestChannel;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Unit-tests {@link StatusCapturingRestChannel} in isolation: it records the literal
 * {@code RestResponse.status()} into {@link QueryCompletedAuditFilter#RESPONSE_STATUS_TRANSIENT} and
 * forwards the response unchanged.
 */
public class StatusCapturingRestChannelTest {

    private static Integer captured(ThreadContext tc) {
        return tc.getTransient(QueryCompletedAuditFilter.RESPONSE_STATUS_TRANSIENT);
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
}
