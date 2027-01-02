/*
 * Copyright 2015-2018 _floragunn_ GmbH
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.transport;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import com.google.common.base.Strings;

import org.opensearch.action.bulk.BulkShardRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.support.replication.TransportReplicationAction.ConcreteShardRequest;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.search.internal.ShardSearchRequest;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.dlsfls.DlsRequestHeadersUtil;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.UserFactory;
import org.opensearch.security.util.ParentChildrenQueryDetector;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportChannel;
import org.opensearch.transport.TransportRequest;
import org.opensearch.transport.TransportRequestHandler;

import tools.jackson.core.type.TypeReference;

public final class SecurityRequestHandler<T extends TransportRequest> implements TransportRequestHandler<T> {

    private static final String DIRECT_CHANNEL_TYPE = "direct";
    private static final String IS_SUGGEST_TRANSIENT = "_opendistro_security_issuggest";
    private static final TypeReference<List<DlsRequestHeadersUtil.DlsRequestHeader>> DLS_HEADERS_TYPE = new TypeReference<>() {
    };

    private final TransportRequestHandler<T> nextHandler;
    private final ThreadPool threadPool;
    private final UserFactory userFactory;
    private final RemoteClusterIdentityPolicy remoteClusterIdentityPolicy;
    private final Supplier<Boolean> actionTraceEnabled;

    SecurityRequestHandler(
        final TransportRequestHandler<T> nextHandler,
        final ThreadPool threadPool,
        final UserFactory userFactory,
        final RemoteClusterIdentityPolicy remoteClusterIdentityPolicy,
        final Supplier<Boolean> actionTraceEnabled
    ) {
        this.nextHandler = nextHandler;
        this.threadPool = threadPool;
        this.userFactory = userFactory;
        this.remoteClusterIdentityPolicy = remoteClusterIdentityPolicy;
        this.actionTraceEnabled = actionTraceEnabled;
    }

    @Override
    public void messageReceived(final T request, final TransportChannel transportChannel, final Task task) throws Exception {
        final ThreadContext threadContext = threadPool.getThreadContext();

        try (ThreadContext.StoredContext ignore = threadContext.newStoredContext(false)) {
            TransportIdentityContext.restoreOrigin(threadContext);
            restoreDlsHeaders(threadContext);

            final String channelType = transportChannel.getChannelType();
            if (channelType == null) {
                throw new RuntimeException("Can not determine channel type (null)");
            }

            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE, channelType);
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME, task.getAction());
            threadContext.putTransient(
                ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_TRANSIENT,
                resolveAllowedLookupIndex(request, threadContext)
            );

            populateShardSearchContext(request, threadContext);

            // bypass non-netty requests
            if (TransportIdentityContext.hasTransientIdentity(threadContext)) {
                TransportIdentityContext.restoreRolesValidation(threadContext);
                addActionTrace(threadContext, "DIR", channelType, false);
                putInitialActionClassHeaderIfAbsent(threadContext, request);
            } else {
                TransportIdentityContext.restoreSerializedIdentity(
                    threadContext,
                    request.remoteAddress(),
                    userFactory,
                    remoteClusterIdentityPolicy
                );
            }

            if (!DIRECT_CHANNEL_TYPE.equals(channelType)) {
                addActionTrace(threadContext, "NETTI", channelType, true);
                putInitialActionClassHeaderIfAbsent(threadContext, request);
            }

            nextHandler.messageReceived(request, transportChannel, task);
        } finally {
            addActionTrace(threadContext, "FIN", transportChannel.getChannelType(), false);
        }
    }

    private static String resolveAllowedLookupIndex(TransportRequest request, ThreadContext threadContext) {
        // Scope field access to this exact lookup GET; never inherit it into a search request.
        return request instanceof GetRequest getRequest
            && DocumentAllowList.get(threadContext).isAllowed(getRequest.index(), getRequest.id()) ? getRequest.index() : null;
    }

    private static void restoreDlsHeaders(ThreadContext threadContext) throws Exception {
        final String dlsRequestHeadersAsString = threadContext.getHeader(ConfigConstants.OPENSEARCH_SECURITY_DLS_REQUEST_HEADERS);
        if (!Strings.isNullOrEmpty(dlsRequestHeadersAsString)) {
            threadContext.putTransient(
                ConfigConstants.OPENSEARCH_SECURITY_DLS_REQUEST_HEADERS,
                DefaultObjectMapper.readValue(dlsRequestHeadersAsString, DLS_HEADERS_TYPE)
            );
        }
    }

    private static void putInitialActionClassHeaderIfAbsent(ThreadContext threadContext, TransportRequest request) {
        if (threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_INITIAL_ACTION_CLASS_HEADER) == null) {
            threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_INITIAL_ACTION_CLASS_HEADER, resolveActionClass(request));
        }
    }

    private static String resolveActionClass(TransportRequest request) {
        if (request instanceof BulkShardRequest bulkShardRequest && bulkShardRequest.items().length == 1) {
            return bulkShardRequest.items()[0].request().getClass().getSimpleName();
        }
        if (request instanceof ConcreteShardRequest<?> concreteShardRequest) {
            return concreteShardRequest.getRequest().getClass().getSimpleName();
        }
        return request.getClass().getSimpleName();
    }

    private static void populateShardSearchContext(TransportRequest request, ThreadContext threadContext) {
        if (request instanceof ShardSearchRequest shardSearchRequest && shardSearchRequest.source() != null) {
            if (shardSearchRequest.source().suggest() != null) {
                threadContext.putTransient(IS_SUGGEST_TRANSIENT, Boolean.TRUE);
            }
            if (shardSearchRequest.source().query() != null
                && ParentChildrenQueryDetector.hasParentOrChildQuery(shardSearchRequest.source().query())) {
                threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_CONTAIN_PARENT_CHILD_QUERY, Boolean.TRUE);
            }
        }
    }

    private void addActionTrace(ThreadContext threadContext, String stage, String channelType, boolean excludeTraceHeaders) {
        if (!actionTraceEnabled.get()) {
            return;
        }
        final Map<String, String> headers = excludeTraceHeaders
            ? threadContext.getHeaders()
                .entrySet()
                .stream()
                .filter(entry -> !entry.getKey().startsWith(TransportHeaderConstants.ACTION_TRACE_HEADER_PREFIX))
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue))
            : threadContext.getHeaders();
        threadContext.putHeader(
            TransportHeaderConstants.ACTION_TRACE_HEADER_PREFIX + System.currentTimeMillis() + "#" + UUID.randomUUID(),
            Thread.currentThread().getName() + " " + stage + " -> " + channelType + " " + headers
        );
    }
}
