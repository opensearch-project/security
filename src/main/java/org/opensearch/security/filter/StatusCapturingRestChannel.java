/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.filter;

import java.io.IOException;

import org.opensearch.common.io.stream.BytesStreamOutput;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.MediaType;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestResponse;
import org.opensearch.rest.StreamingRestChannel;

/**
 * A {@link RestChannel} that delegates every call to the channel it wraps and, at
 * {@link #sendResponse(RestResponse)}, records the HTTP status the response carries into the
 * {@link QueryCompletedAuditFilter#RESPONSE_STATUS_TRANSIENT} ThreadContext transient before sending.
 *
 * <p>This is the single source of truth for {@code audit_rest_response_status}: the literal
 * {@code RestResponse.status()} the handler sent to the client, captured with no exception-to-status
 * reasoning. {@link QueryCompletedAuditFilter} reads the transient when it writes the QUERY_COMPLETED
 * record. The pattern (a delegating {@code RestChannel} that observes the outgoing response) matches
 * core's {@code TraceableRestChannel} and {@code RestController.ResourceHandlingHttpChannel}.</p>
 *
 * <p>Only the first status sent in a request is recorded (guarded against a double send, and against
 * {@code ThreadContext.putTransient} throwing on a duplicate key). The transient is request-scoped —
 * core stashes a fresh ThreadContext per REST request — so it never leaks across requests, and a
 * non-PPL request that never has its transient read is harmless.</p>
 */
public final class StatusCapturingRestChannel implements RestChannel {

    private final RestChannel delegate;
    private final ThreadContext threadContext;

    private StatusCapturingRestChannel(RestChannel delegate, ThreadContext threadContext) {
        this.delegate = delegate;
        this.threadContext = threadContext;
    }

    /**
     * Wraps {@code delegate} so the status it sends is captured. A {@link StreamingRestChannel} is
     * returned unwrapped: PPL is not a streaming route, and wrapping a streaming channel in a plain
     * {@code RestChannel} would break streaming handlers that cast to {@code StreamingRestChannel}
     * (the same guard core's {@code TraceableRestChannel.create} applies).
     */
    public static RestChannel wrap(RestChannel delegate, ThreadContext threadContext) {
        if (delegate instanceof StreamingRestChannel) {
            return delegate;
        }
        return new StatusCapturingRestChannel(delegate, threadContext);
    }

    @Override
    public void sendResponse(RestResponse response) {
        if (response != null && threadContext.getTransient(QueryCompletedAuditFilter.RESPONSE_STATUS_TRANSIENT) == null) {
            RestStatus status = response.status();
            if (status != null) {
                threadContext.putTransient(QueryCompletedAuditFilter.RESPONSE_STATUS_TRANSIENT, status.getStatus());
            }
        }
        delegate.sendResponse(response);
    }

    @Override
    public XContentBuilder newBuilder() throws IOException {
        return delegate.newBuilder();
    }

    @Override
    public XContentBuilder newErrorBuilder() throws IOException {
        return delegate.newErrorBuilder();
    }

    @Override
    public XContentBuilder newBuilder(MediaType mediaType, boolean useFiltering) throws IOException {
        return delegate.newBuilder(mediaType, useFiltering);
    }

    @Override
    public XContentBuilder newBuilder(MediaType mediaType, MediaType responseContentType, boolean useFiltering) throws IOException {
        return delegate.newBuilder(mediaType, responseContentType, useFiltering);
    }

    @Override
    public BytesStreamOutput bytesOutput() {
        return delegate.bytesOutput();
    }

    @Override
    public RestRequest request() {
        return delegate.request();
    }

    @Override
    public boolean detailedErrorsEnabled() {
        return delegate.detailedErrorsEnabled();
    }

    @Override
    public boolean detailedErrorStackTraceEnabled() {
        return delegate.detailedErrorStackTraceEnabled();
    }
}
