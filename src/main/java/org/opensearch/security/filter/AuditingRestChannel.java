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
import org.opensearch.core.xcontent.MediaType;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestResponse;
import org.opensearch.rest.StreamingRestChannel;

/**
 * A {@link RestChannel} that passes each response to the channel it wraps and reports the first one to the request's
 * {@link RestAuditContext}: before sending, so the context records the HTTP status and an auditor can read the body, and
 * after sending, so the auditor can write its record.
 */
public final class AuditingRestChannel implements RestChannel {

    private final RestChannel delegate;
    private final RestAuditContext context;

    private AuditingRestChannel(RestChannel delegate, RestAuditContext context) {
        this.delegate = delegate;
        this.context = context;
    }

    /**
     * Wraps {@code delegate} so its responses are reported to {@code context}; a streaming channel is returned unwrapped,
     * so handlers that cast to it still work.
     */
    public static RestChannel wrap(RestChannel delegate, RestAuditContext context) {
        if (delegate instanceof StreamingRestChannel) {
            return delegate;
        }
        context.attachChannel();
        return new AuditingRestChannel(delegate, context);
    }

    @Override
    public void sendResponse(RestResponse response) {
        context.onResponse(response);
        try {
            delegate.sendResponse(response);
        } finally {
            context.onResponseSent();
        }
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
