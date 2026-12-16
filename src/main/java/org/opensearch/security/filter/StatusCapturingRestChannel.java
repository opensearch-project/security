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
 * A {@link RestChannel} that delegates to the channel it wraps and records the HTTP status of the
 * response it sends into the {@link QueryCompletedAuditFilter#RESPONSE_STATUS_TRANSIENT} transient,
 * which {@link QueryCompletedAuditFilter} reads. Only the first status is recorded.
 */
public final class StatusCapturingRestChannel implements RestChannel {

    private final RestChannel delegate;
    private final ThreadContext threadContext;

    private StatusCapturingRestChannel(RestChannel delegate, ThreadContext threadContext) {
        this.delegate = delegate;
        this.threadContext = threadContext;
    }

    public static RestChannel wrap(RestChannel delegate, ThreadContext threadContext) {
        // A streaming channel is returned unwrapped so handlers that cast to StreamingRestChannel still work.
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
