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
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.DeprecationHandler;
import org.opensearch.core.xcontent.MediaType;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestResponse;
import org.opensearch.rest.StreamingRestChannel;

/**
 * A {@link RestChannel} that delegates to the channel it wraps and records, into ThreadContext
 * transients that {@link QueryCompletedAuditTaskListener} reads, the HTTP status and REST path of the
 * response it sends and, for a successful PPL query response, the result-set row and column counts.
 * Only the first response is recorded.
 */
public final class StatusCapturingRestChannel implements RestChannel {

    // sql's RestPPLQueryAction.QUERY_API_ENDPOINT, matched by string because Security does not depend on sql.
    private static final String PPL_QUERY_PATH = "/_plugins/_ppl";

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
        if (response != null && threadContext.getTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT) == null) {
            RestStatus status = response.status();
            if (status != null) {
                threadContext.putTransient(QueryCompletedAuditTaskListener.RESPONSE_STATUS_TRANSIENT, status.getStatus());
                final RestRequest request = delegate.request();
                if (request != null) {
                    threadContext.putTransient(QueryCompletedAuditTaskListener.RESPONSE_PATH_TRANSIENT, request.path());
                }
                // Read the counts before delegating: the body bytes are held by the response here, so
                // this never reads buffers a later send might release.
                captureResultSet(status, response);
            }
        }
        delegate.sendResponse(response);
    }

    private void captureResultSet(RestStatus status, RestResponse response) {
        if (status != RestStatus.OK) {
            return;
        }
        final RestRequest request = delegate.request();
        if (request == null || !PPL_QUERY_PATH.equals(request.path())) {
            return;
        }
        final String contentType = response.contentType();
        if (contentType == null || !contentType.contains("application/json")) {
            return;
        }
        try {
            final BytesReference content = response.content();
            if (content == null) {
                return;
            }
            final int[] counts = countSchemaAndDatarows(content);
            if (counts != null) {
                threadContext.putTransient(QueryCompletedAuditTaskListener.RESULT_COLUMN_COUNT_TRANSIENT, counts[0]);
                threadContext.putTransient(QueryCompletedAuditTaskListener.RESULT_ROW_COUNT_TRANSIENT, counts[1]);
            }
        } catch (Exception ignored) {
            // A malformed or unexpected body must never affect the response; the counts are omitted.
        }
    }

    /**
     * Streams the jdbc body and returns {@code {columnCount, rowCount}} from the lengths of the top-level
     * {@code schema} and {@code datarows} arrays, or null when the body is not that shape. Array entries
     * are skipped, so memory does not grow with the result size.
     */
    private static int[] countSchemaAndDatarows(BytesReference content) throws IOException {
        try (
            XContentParser parser = XContentHelper.createParser(
                NamedXContentRegistry.EMPTY,
                DeprecationHandler.IGNORE_DEPRECATIONS,
                content,
                XContentType.JSON
            )
        ) {
            if (parser.nextToken() != XContentParser.Token.START_OBJECT) {
                return null;
            }
            int columnCount = -1;
            int rowCount = -1;
            while (parser.nextToken() != XContentParser.Token.END_OBJECT) {
                final String field = parser.currentName();
                final XContentParser.Token value = parser.nextToken();
                if ("schema".equals(field) && value == XContentParser.Token.START_ARRAY) {
                    columnCount = countArrayEntries(parser);
                } else if ("datarows".equals(field) && value == XContentParser.Token.START_ARRAY) {
                    rowCount = countArrayEntries(parser);
                } else {
                    parser.skipChildren();
                }
            }
            return (columnCount < 0 || rowCount < 0) ? null : new int[] { columnCount, rowCount };
        }
    }

    private static int countArrayEntries(XContentParser parser) throws IOException {
        int count = 0;
        while (parser.nextToken() != XContentParser.Token.END_ARRAY) {
            count++;
            parser.skipChildren();
        }
        return count;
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
