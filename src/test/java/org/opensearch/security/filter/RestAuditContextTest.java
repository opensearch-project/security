/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestResponse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RestAuditContextTest {

    private static final class CountingAuditor implements RestAuditContext.ResponseAuditor {
        final AtomicInteger responses = new AtomicInteger();
        final AtomicInteger sent = new AtomicInteger();

        @Override
        public void onResponse(RestResponse response) {
            responses.incrementAndGet();
        }

        @Override
        public void afterResponseSent() {
            sent.incrementAndGet();
        }
    }

    private static RestAuditContext withChannel() {
        RestAuditContext context = new RestAuditContext("/_plugins/_ppl");
        context.attachChannel();
        return context;
    }

    @Test
    public void withoutChannel_takesNoAuditor() {
        assertFalse(new RestAuditContext("/_plugins/_ppl").setResponseAuditor(new CountingAuditor()));
    }

    @Test
    public void takesOnlyTheFirstAuditor() {
        RestAuditContext context = withChannel();
        assertTrue(context.setResponseAuditor(new CountingAuditor()));
        assertFalse(context.setResponseAuditor(new CountingAuditor()));
    }

    @Test
    public void auditorSetAfterTheSend_runsAtOnce() {
        RestAuditContext context = withChannel();
        context.onResponse(new BytesRestResponse(RestStatus.OK, "{}"));
        context.onResponseSent();
        CountingAuditor auditor = new CountingAuditor();
        assertTrue(context.setResponseAuditor(auditor));
        assertEquals(1, auditor.sent.get());
        assertEquals(0, auditor.responses.get());
        assertEquals(200, context.responseStatus());
    }

    /** Completion and send racing on two threads still run the auditor exactly once. */
    @Test
    public void racingSetAndSend_runTheAuditorExactlyOnce() throws Exception {
        for (int i = 0; i < 2000; i++) {
            RestAuditContext context = withChannel();
            CountingAuditor auditor = new CountingAuditor();
            CyclicBarrier start = new CyclicBarrier(2);
            Thread completer = new Thread(() -> {
                await(start);
                context.setResponseAuditor(auditor);
            });
            Thread sender = new Thread(() -> {
                await(start);
                context.onResponse(new BytesRestResponse(RestStatus.OK, "{}"));
                context.onResponseSent();
            });
            completer.start();
            sender.start();
            completer.join();
            sender.join();
            assertEquals("iteration " + i, 1, auditor.sent.get());
        }
    }

    private static void await(CyclicBarrier barrier) {
        try {
            barrier.await();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
}
