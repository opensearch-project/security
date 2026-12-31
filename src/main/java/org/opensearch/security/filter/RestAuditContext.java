/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.rest.RestResponse;

/**
 * Audit state for one REST request, shared by {@link SecurityRestFilter}, {@link AuditingRestChannel} and code that runs
 * later for the request, which finds it in the {@link #TRANSIENT} ThreadContext transient. It can be written and read on
 * different threads.
 */
public final class RestAuditContext {

    private static final Logger log = LogManager.getLogger(RestAuditContext.class);

    /** ThreadContext transient that holds the context of the current REST request. */
    public static final String TRANSIENT = "_opendistro_security_rest_audit_context";

    /** Called by the channel for the first response of the request. */
    public interface ResponseAuditor {
        /** Called before the response is passed to the wrapped channel, while its body can still be read. */
        void onResponse(RestResponse response);

        /** Called once, after the response was passed to the wrapped channel. */
        void afterResponseSent();
    }

    private final String path;
    private final AtomicBoolean channelAttached = new AtomicBoolean();
    private final AtomicBoolean responseSeen = new AtomicBoolean();
    private final AtomicBoolean auditorClaimed = new AtomicBoolean();
    private final AtomicReference<ResponseAuditor> auditor = new AtomicReference<>();
    private volatile int responseStatus;
    private volatile boolean responseSent;

    /** Creates the context for a request to {@code path}. */
    public RestAuditContext(String path) {
        this.path = path;
    }

    /** Returns the context of the current REST request, or null when the thread carries none. */
    public static RestAuditContext current(ThreadContext threadContext) {
        return threadContext.getTransient(TRANSIENT);
    }

    /** Returns the path of the REST request. */
    public String path() {
        return path;
    }

    /** Returns the HTTP status of the first response sent, or 0 when none was sent yet. */
    public int responseStatus() {
        return responseStatus;
    }

    /**
     * Leaves {@code responseAuditor} for the channel to call, and returns false when no channel will call it: no
     * {@link AuditingRestChannel} wraps this request, or another auditor was left first.
     */
    public boolean setResponseAuditor(ResponseAuditor responseAuditor) {
        if (!channelAttached.get() || !auditorClaimed.compareAndSet(false, true)) {
            return false;
        }
        auditor.set(responseAuditor);
        // The response may have gone out on another thread before the auditor was set.
        if (responseSent) {
            runAfterResponseSent();
        }
        return true;
    }

    void attachChannel() {
        channelAttached.set(true);
    }

    void onResponse(RestResponse response) {
        if (response == null || response.status() == null || !responseSeen.compareAndSet(false, true)) {
            return;
        }
        responseStatus = response.status().getStatus();
        final ResponseAuditor current = auditor.get();
        if (current != null) {
            try {
                current.onResponse(response);
            } catch (Exception e) {
                // Auditing must never stop the response from being sent.
                log.error("REST response auditor failed", e);
            }
        }
    }

    void onResponseSent() {
        responseSent = true;
        runAfterResponseSent();
    }

    private void runAfterResponseSent() {
        final ResponseAuditor current = auditor.getAndSet(null);
        if (current != null) {
            try {
                current.afterResponseSent();
            } catch (Exception e) {
                log.error("REST response auditor failed", e);
            }
        }
    }
}
