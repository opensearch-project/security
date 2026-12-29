/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 */

package org.opensearch.security.ssl.http.netty;

import java.util.Set;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.http.netty4.Netty4HttpChannel;
import org.opensearch.http.netty4.Netty4HttpServerTransport;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.filter.SecurityRestFilter;
import org.opensearch.security.ssl.OpenSearchSecuritySSLPlugin;
import org.opensearch.threadpool.ThreadPool;

import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpVersion;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class Netty4HttpRequestHeaderVerifierTests {

    private static final SecurityResponse REJECTION = new SecurityResponse(401, "Unauthorized");

    private SecurityRestFilter restFilter;
    private EmbeddedChannel channel;

    @Before
    public void setUp() {
        restFilter = mock(SecurityRestFilter.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        Settings settings = Settings.builder().put(OpenSearchSecuritySSLPlugin.CLIENT_TYPE, "node").build();

        channel = new EmbeddedChannel(new Netty4HttpRequestHeaderVerifier(restFilter, threadPool, settings));
        channel.attr(Netty4HttpServerTransport.HTTP_CHANNEL_KEY).set(mock(Netty4HttpChannel.class));
    }

    @After
    public void tearDown() {
        channel.finishAndReleaseAll();
    }

    @Test
    public void rejectedRequestStoresEarlyResponse() throws Exception {
        rejectNextRequest();

        channel.writeInbound(request("/_search"));

        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).get(), is(REJECTION));
        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.IS_AUTHENTICATED).get(), is(false));
    }

    /**
     * The attributes are only consumed further down the request path, so a request that does not get that far,
     * such as one for a path without a REST handler, leaves them on the channel for the next request.
     */
    @Test
    public void acceptedRequestDoesNotInheritEarlyResponseOfPreviousRequest() throws Exception {
        rejectNextRequest();
        channel.writeInbound(request("/.git/HEAD"));
        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).get(), is(notNullValue()));

        doNothing().when(restFilter).checkAndAuthenticateRequest(any());
        channel.writeInbound(request("/_search"));

        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).get(), is(nullValue()));
        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.IS_AUTHENTICATED).get(), is(true));
    }

    @Test
    public void failedRequestDoesNotInheritAttributesLeftByPreviousRequest() throws Exception {
        channel.attr(Netty4HttpRequestHeaderVerifier.UNCONSUMED_PARAMS).set(Set.of("left-behind"));
        channel.attr(Netty4HttpRequestHeaderVerifier.CONTEXT_TO_RESTORE).set(() -> {});

        // The verifier stores neither attribute for a request it fails on, so anything read back is a leftover
        doThrow(new OpenSearchSecurityException("failed")).when(restFilter).checkAndAuthenticateRequest(any());
        channel.writeInbound(request("/_search"));

        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.UNCONSUMED_PARAMS).get(), is(nullValue()));
        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.CONTEXT_TO_RESTORE).get(), is(nullValue()));
        assertThat(channel.attr(Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE).get(), is(notNullValue()));
    }

    private void rejectNextRequest() throws Exception {
        doAnswer(invocation -> {
            invocation.<SecurityRequestChannel>getArgument(0).queueForSending(REJECTION);
            return null;
        }).when(restFilter).checkAndAuthenticateRequest(any());
    }

    private static DefaultHttpRequest request(String uri) {
        return new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri);
    }
}
