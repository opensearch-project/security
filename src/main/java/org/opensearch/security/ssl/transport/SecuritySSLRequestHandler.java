/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2015-2017 floragunn GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package org.opensearch.security.ssl.transport;

import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.function.Supplier;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.extensions.ExtensionsManager;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.ssl.SslExceptionHandler;
import org.opensearch.security.ssl.util.ExceptionUtils;
import org.opensearch.security.ssl.util.SSLRequestHelper;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.HeaderHelper;
import org.opensearch.security.transport.InterClusterRequestEvaluator;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportChannel;
import org.opensearch.transport.TransportRequest;
import org.opensearch.transport.TransportRequestHandler;

import io.netty.handler.ssl.SslHandler;

import static org.opensearch.security.support.HeaderHelper.isDualModeRequest;

public final class SecuritySSLRequestHandler<T extends TransportRequest> implements TransportRequestHandler<T> {

    public static final String PEER_CERTIFICATES_TRANSIENT = "_opendistro_security_ssl_transport_peer_certificates";
    public static final String LOCAL_CERTIFICATES_TRANSIENT = "_opendistro_security_ssl_transport_local_certificates";
    public static final String PROTOCOL_TRANSIENT = "_opendistro_security_ssl_transport_protocol";
    public static final String CIPHER_TRANSIENT = "_opendistro_security_ssl_transport_cipher";

    private static final Logger log = LogManager.getLogger(SecuritySSLRequestHandler.class);
    private static final String DIRECT_CHANNEL_TYPE = "direct";
    private static final String HANDSHAKE_ACTION = "internal:transport/handshake";
    private static final String INTERNAL_ACTION_PREFIX = "internal:";
    private static final String REMOTE_CLUSTER_NAME_HEADER = "_opendistro_security_remotecn";
    private static final String EXTENSION_UNIQUE_ID_HEADER = "extension_unique_id";

    private final String action;
    private final TransportRequestHandler<T> nextHandler;
    private final ThreadPool threadPool;
    private final PrincipalExtractor principalExtractor;
    private final SslExceptionHandler errorHandler;
    private final SSLConfig sslConfig;
    private final AuditLog auditLog;
    private final InterClusterRequestEvaluator requestEvalProvider;
    private final ClusterService clusterService;
    private final Supplier<ExtensionsManager> extensionsManagerSupplier;
    private final boolean enforcePeerTrust;

    public SecuritySSLRequestHandler(
        String action,
        TransportRequestHandler<T> nextHandler,
        ThreadPool threadPool,
        final PrincipalExtractor principalExtractor,
        final SSLConfig sslConfig,
        final SslExceptionHandler errorHandler
    ) {
        this.action = action;
        this.nextHandler = nextHandler;
        this.threadPool = threadPool;
        this.principalExtractor = principalExtractor;
        this.sslConfig = sslConfig;
        this.errorHandler = errorHandler;
        this.auditLog = null;
        this.requestEvalProvider = null;
        this.clusterService = null;
        this.extensionsManagerSupplier = () -> null;
        this.enforcePeerTrust = false;
    }

    public SecuritySSLRequestHandler(
        String action,
        TransportRequestHandler<T> nextHandler,
        ThreadPool threadPool,
        final PrincipalExtractor principalExtractor,
        final SSLConfig sslConfig,
        final SslExceptionHandler errorHandler,
        final AuditLog auditLog,
        final InterClusterRequestEvaluator requestEvalProvider,
        final ClusterService clusterService,
        final Supplier<ExtensionsManager> extensionsManagerSupplier
    ) {
        this.action = action;
        this.nextHandler = nextHandler;
        this.threadPool = threadPool;
        this.principalExtractor = principalExtractor;
        this.sslConfig = sslConfig;
        this.errorHandler = errorHandler;
        this.auditLog = auditLog;
        this.requestEvalProvider = requestEvalProvider;
        this.clusterService = clusterService;
        this.extensionsManagerSupplier = extensionsManagerSupplier;
        this.enforcePeerTrust = true;
    }

    @Override
    public void messageReceived(T request, TransportChannel channel, Task task) throws Exception {
        final ThreadContext threadContext = threadPool == null ? null : threadPool.getThreadContext();
        rejectSpoofedHeaders(threadContext, channel);

        final String channelType = channel.getChannelType();
        if (channelType == null || DIRECT_CHANNEL_TYPE.equals(channelType)) {
            nextHandler.messageReceived(request, channel, task);
            return;
        }

        if (!enforcePeerTrust && !isSslNetworkChannel(channelType)) {
            nextHandler.messageReceived(request, channel, task);
            return;
        }

        try (ThreadContext.StoredContext ignore = threadContext != null ? threadContext.newStoredContext(false) : null) {
            populateSslContext(request, channel, task, threadContext);
            if (enforcePeerTrust && !verifyPeerAccess(request, channel, task, threadContext)) {
                return;
            }
            nextHandler.messageReceived(request, channel, task);
        }
    }

    private void rejectSpoofedHeaders(ThreadContext threadContext, TransportChannel channel) throws Exception {
        if (SSLRequestHelper.containsBadHeader(threadContext, "_opendistro_security_ssl_")) {
            final Exception exception = ExceptionUtils.createBadHeaderException();
            channel.sendResponse(exception);
            throw exception;
        }
    }

    private void populateSslContext(T request, TransportChannel channel, Task task, ThreadContext threadContext) throws Exception {
        final String channelType = channel.getChannelType();
        if (!isSslNetworkChannel(channelType)) {
            return;
        }

        final boolean isStreamChannel = "stream-transport".equals(channelType);
        try {
            final SSLSession sslSession = isStreamChannel
                ? channel.get("ssl_session", SSLSession.class).orElse(null)
                : channel.get("ssl_server", SslHandler.class).map(sslHandler -> sslHandler.engine().getSession()).orElse(null);
            if (sslSession == null) {
                if (sslConfig.isDualModeEnabled()) {
                    log.info("Communication in dual mode. Skipping SSL handler check");
                    if (threadContext != null) {
                        threadContext.putTransient(ConfigConstants.SECURITY_SSL_DUAL_MODE_SKIP_SECURITY, Boolean.TRUE);
                    }
                    return;
                }
                final Exception exception = new OpenSearchException("No ssl handler found (SG 11)");
                errorHandler.logError(exception, request, action, task, 0);
                channel.sendResponse(exception);
                throw exception;
            }

            final Certificate[] peerCerts = sslSession.getPeerCertificates();
            final Certificate[] localCerts = sslSession.getLocalCertificates();

            if (peerCerts == null
                || peerCerts.length == 0
                || !(peerCerts[0] instanceof X509Certificate)
                || localCerts == null
                || localCerts.length == 0
                || !(localCerts[0] instanceof X509Certificate)) {
                final Exception exception = new OpenSearchException("No X509 transport client certificates found (SG 12)");
                errorHandler.logError(exception, request, action, task, 0);
                channel.sendResponse(exception);
                throw exception;
            }

            final X509Certificate[] x509PeerCerts = Arrays.copyOf(peerCerts, peerCerts.length, X509Certificate[].class);
            final X509Certificate[] x509LocalCerts = Arrays.copyOf(localCerts, localCerts.length, X509Certificate[].class);
            final String principal = principalExtractor == null
                ? null
                : principalExtractor.extractPrincipal(x509PeerCerts[0], PrincipalExtractor.Type.TRANSPORT);

            if (threadContext != null) {
                evaluatePeerCertificateTrust(request, x509LocalCerts, x509PeerCerts, principal, threadContext);
                // in the case of ssl plugin only: threadContext and principalExtractor are null
                threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_PRINCIPAL, principal);
                threadContext.putTransient(PEER_CERTIFICATES_TRANSIENT, x509PeerCerts);
                threadContext.putTransient(LOCAL_CERTIFICATES_TRANSIENT, x509LocalCerts);
                threadContext.putTransient(PROTOCOL_TRANSIENT, sslSession.getProtocol());
                threadContext.putTransient(CIPHER_TRANSIENT, sslSession.getCipherSuite());
            }
        } catch (final SSLPeerUnverifiedException e) {
            errorHandler.logError(e, request, action, task, 0);
            final Exception exception = ExceptionsHelper.convertToOpenSearchException(e);
            channel.sendResponse(exception);
            throw exception;
        } catch (final Exception e) {
            errorHandler.logError(e, request, action, task, 0);
            throw e;
        }
    }

    private boolean handleDualModeBypass(TransportRequest request, ThreadContext threadContext) {
        if (!isDualModeRequest(threadContext)) {
            return false;
        }
        if (hasPrepopulatedIdentityWithoutAddress(threadContext)) {
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS, request.remoteAddress());
        }
        if (threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN) == null
            && threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN_HEADER) == null) {
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, Origin.TRANSPORT.toString());
        }
        if (threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST) == null) {
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST, Boolean.TRUE);
        }
        return true;
    }

    private boolean verifyAuthenticatedPeer(T request, TransportChannel channel, Task task, ThreadContext threadContext) throws Exception {
        final String channelType = channel.getChannelType();
        final String requestAction = task.getAction();
        if (!isTrustedPeer(threadContext) && isRestrictedInternalOrShardAction(requestAction)) {
            if (auditLog != null) {
                auditLog.logMissingPrivileges(requestAction, request, task);
            }
            log.error(
                "Internal or shard requests ({}) not allowed from a non-server node for transport type {}",
                requestAction,
                channelType
            );
            channel.sendResponse(
                new OpenSearchSecurityException(
                    "Internal or shard requests not allowed from a non-server node for transport type " + channelType
                )
            );
            return false;
        }

        final String principal = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_PRINCIPAL);
        if (principal == null) {
            final String msg = "No SSL client certificates found for transport type "
                + channelType
                + ". OpenSearch Security needs the OpenSearch Security SSL plugin to be installed";
            final Exception ex = new OpenSearchSecurityException(msg);
            if (auditLog != null) {
                auditLog.logSSLException(request, ex, requestAction, task);
            }
            log.error(msg);
            channel.sendResponse(ex);
            return false;
        }

        if (threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN) == null
            && threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN_HEADER) == null) {
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, Origin.TRANSPORT.toString());
        }

        if (!isTrustedPeer(threadContext)) {
            final OpenSearchException exception = ExceptionUtils.clusterWrongNodeCertConfigException(principal);
            log.error(exception.toString());
            channel.sendResponse(exception);
            return false;
        }
        return true;
    }

    private boolean verifyPeerAccess(T request, TransportChannel channel, Task task, ThreadContext threadContext) throws Exception {
        if (handleDualModeBypass(request, threadContext)) {
            return true;
        }
        return verifyAuthenticatedPeer(request, channel, task, threadContext);
    }

    private static boolean hasPrepopulatedIdentityWithoutAddress(ThreadContext threadContext) {
        return threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS) == null
            && (threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER) != null
                || threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER) != null
                || threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES) != null);
    }

    private static boolean isRestrictedInternalOrShardAction(String requestAction) {
        return requestAction != null
            && !HANDSHAKE_ACTION.equals(requestAction)
            && (requestAction.startsWith(INTERNAL_ACTION_PREFIX) || requestAction.contains("["));
    }

    private static boolean isTrustedPeer(ThreadContext threadContext) {
        return HeaderHelper.isLocalClusterNodeRequest(threadContext)
            || HeaderHelper.isRemoteClusterNodeRequest(threadContext)
            || HeaderHelper.isExtensionRequest(threadContext);
    }

    private void evaluatePeerCertificateTrust(
        TransportRequest request,
        X509Certificate[] localCerts,
        X509Certificate[] peerCerts,
        String principal,
        ThreadContext threadContext
    ) {
        if (requestEvalProvider == null || clusterService == null) {
            return;
        }

        final boolean isNodeCertificateRequest = requestEvalProvider.isInterClusterRequest(request, localCerts, peerCerts, principal);
        final boolean isTraceEnabled = log.isTraceEnabled();
        if (isNodeCertificateRequest) {
            if (clusterService.getClusterName().value().equals(threadContext.getHeader(REMOTE_CLUSTER_NAME_HEADER))) {
                if (isTraceEnabled && action != null && !action.startsWith("internal:")) {
                    log.trace("Is local cluster node request ({}/{}/{})", action, request.getClass(), request.remoteAddress());
                }
                threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST, Boolean.TRUE);
            } else {
                threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST, Boolean.TRUE);
            }
        } else if (isTraceEnabled) {
            log.trace("Is not a node certificate request");
        }

        final String extensionUniqueId = threadContext.getHeader(EXTENSION_UNIQUE_ID_HEADER);
        if (extensionUniqueId != null) {
            final ExtensionsManager extManager = extensionsManagerSupplier.get();
            if (extManager != null && extManager.lookupExtensionSettingsById(extensionUniqueId).isPresent()) {
                threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_EXTENSION_REQUEST, Boolean.TRUE);
            }
        }
    }

    private static boolean isSslNetworkChannel(String channelType) {
        // the stream transport (Arrow Flight) is a network transport like netty4 and must verify the peer certificate the same way
        return "transport".equals(channelType) || "stream-transport".equals(channelType);
    }
}
