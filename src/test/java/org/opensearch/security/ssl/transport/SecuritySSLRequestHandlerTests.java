/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.ssl.transport;

import java.io.FileInputStream;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.security.Principal;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.network.NetworkModule;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.core.transport.TransportResponse;
import org.opensearch.env.Environment;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.NullAuditLog;
import org.opensearch.security.ssl.SslExceptionHandler;
import org.opensearch.security.ssl.SslSettingsManager;
import org.opensearch.security.ssl.config.CertType;
import org.opensearch.security.ssl.util.SSLConfigConstants;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.security.transport.DefaultInterClusterRequestEvaluator;
import org.opensearch.security.transport.InterClusterRequestEvaluator;
import org.opensearch.security.user.User;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportChannel;
import org.opensearch.transport.TransportRequest;
import org.opensearch.transport.TransportRequestHandler;

import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.ssl.SslHandler;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class SecuritySSLRequestHandlerTests {

    private static final String ACTION = "indices:data/read/search";
    private static final TransportAddress REMOTE_ADDRESS = new TransportAddress(new InetSocketAddress("127.0.0.1", 9300));
    private static final SSLConfig DUAL_MODE_SSL_CONFIG = new SSLConfig(
        Settings.builder().put(SecuritySettings.SSL_DUAL_MODE_SETTING.getKey(), true).build()
    );

    private static X509Certificate[] nodeCertChain;
    private static X509Certificate[] clientCertChain;
    private static SslSettingsManager sslSettingsManager;

    private ThreadPool threadPool;
    private ThreadContext threadContext;
    private PrincipalExtractor principalExtractor;
    private InterClusterRequestEvaluator requestEvaluator;
    private ClusterService clusterService;
    private RecordingSslExceptionHandler errorHandler;
    private RecordingAuditLog auditLog;
    private RecordingTransportChannel channel;
    private TransportRequest request;
    private Task task;

    @BeforeClass
    public static void initCertificates() throws Exception {
        nodeCertChain = loadCertificates("ssl/reload/node.crt.pem");
        clientCertChain = loadCertificates("ssl/spock.crt.pem");

        final Path sslDir = FileHelper.getAbsoluteFilePathFromClassPath("ssl");
        final Settings sslSettings = Settings.builder()
            .put(Environment.PATH_HOME_SETTING.getKey(), sslDir.getParent().toString())
            .put("client.type", "node")
            .put(SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED, false)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_PEMCERT_FILEPATH, sslDir.resolve("reload/node.crt.pem").toString())
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_PEMKEY_FILEPATH, sslDir.resolve("reload/node.key.pem").toString())
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_PEMTRUSTEDCAS_FILEPATH, sslDir.resolve("reload/root-ca.pem").toString())
            .put(NetworkModule.TRANSPORT_SSL_ENFORCE_HOSTNAME_VERIFICATION_KEY, false)
            .build();
        sslSettingsManager = new SslSettingsManager(new Environment(sslSettings, sslDir));
    }

    @Before
    public void setUp() {
        final Settings settings = Settings.builder()
            .put("node.name", "ssl-handler-test")
            .put(ClusterName.CLUSTER_NAME_SETTING.getKey(), "local-cluster")
            .build();
        threadPool = new ThreadPool(settings);
        threadContext = threadPool.getThreadContext();
        principalExtractor = new DefaultPrincipalExtractor();
        requestEvaluator = new DefaultInterClusterRequestEvaluator(
            Settings.builder().put(ConfigConstants.SECURITY_CERT_OID, "1.2.3.4.5.5").build()
        );
        clusterService = new ClusterService(settings, new ClusterSettings(settings, ClusterSettings.BUILT_IN_CLUSTER_SETTINGS), threadPool);
        errorHandler = new RecordingSslExceptionHandler();
        auditLog = new RecordingAuditLog();
        channel = new RecordingTransportChannel("transport");
        request = new TransportRequest.Empty();
        request.remoteAddress(REMOTE_ADDRESS);
        task = newTask(ACTION);
    }

    @After
    public void tearDown() {
        clusterService.close();
        ThreadPool.terminate(threadPool, 5, TimeUnit.SECONDS);
    }

    @Test
    public void testRejectsSpoofedSslHeader() {
        threadContext.putHeader("_opendistro_security_ssl_transport_principal", "CN=spoofed");
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createSslOnlyHandler(
            SSLConfig.NO_SSL_CONFIG,
            (req, ch, t) -> invoked.set(true)
        );

        final OpenSearchException ex = assertThrows(OpenSearchException.class, () -> handler.messageReceived(request, channel, task));

        assertFalse(invoked.get());
        assertSame(ex, channel.sentException);
    }

    @Test
    public void testNonNetworkChannelBypassesSslInspection() throws Exception {
        channel = new RecordingTransportChannel("direct");
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createSslOnlyHandler(
            SSLConfig.NO_SSL_CONFIG,
            (req, ch, t) -> invoked.set(true)
        );

        handler.messageReceived(request, channel, task);

        assertTrue(invoked.get());
        assertNull(channel.sentException);
        assertNull(errorHandler.loggedError);
    }

    @Test
    public void testMissingSslSessionWhenDualModeDisabledFailsWithSg11() {
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createSslOnlyHandler(
            SSLConfig.NO_SSL_CONFIG,
            (req, ch, t) -> invoked.set(true)
        );

        final OpenSearchException ex = assertThrows(OpenSearchException.class, () -> handler.messageReceived(request, channel, task));

        assertTrue(ex.getMessage().contains("SG 11"));
        assertFalse(invoked.get());
        assertSame(ex, channel.sentException);
        assertSame(ex, errorHandler.loggedError);
        assertEquals(ACTION, errorHandler.loggedAction);
    }

    @Test
    public void testMissingSslSessionWhenDualModeEnabledMarksContextAndRestoresAfterCompletion() throws Exception {
        final AtomicBoolean sawDualModeSkip = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createSslOnlyHandler(
            DUAL_MODE_SSL_CONFIG,
            (req, ch, t) -> sawDualModeSkip.set(
                threadContext.getTransient(ConfigConstants.SECURITY_SSL_DUAL_MODE_SKIP_SECURITY) == Boolean.TRUE
            )
        );

        handler.messageReceived(request, channel, task);

        assertTrue(sawDualModeSkip.get());
        assertNull(threadContext.getTransient(ConfigConstants.SECURITY_SSL_DUAL_MODE_SKIP_SECURITY));
        assertNull(errorHandler.loggedError);
    }

    @Test
    public void testMissingX509CertificatesFailsWithSg12() {
        channel = new RecordingTransportChannel("stream-transport").withAttribute(
            "ssl_session",
            new TestSslSession(new Certificate[0], new Certificate[0], null)
        );
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createSslOnlyHandler(
            SSLConfig.NO_SSL_CONFIG,
            (req, ch, t) -> invoked.set(true)
        );

        final OpenSearchException ex = assertThrows(OpenSearchException.class, () -> handler.messageReceived(request, channel, task));

        assertTrue(ex.getMessage().contains("SG 12"));
        assertFalse(invoked.get());
        assertSame(ex, channel.sentException);
        assertSame(ex, errorHandler.loggedError);
    }

    @Test
    public void testUnverifiedPeerTranslatesAndLogsSslException() {
        final SSLPeerUnverifiedException unverified = new SSLPeerUnverifiedException("peer not verified");
        channel = new RecordingTransportChannel("stream-transport").withAttribute(
            "ssl_session",
            new TestSslSession(null, nodeCertChain, unverified)
        );
        final SecuritySSLRequestHandler<TransportRequest> handler = createSslOnlyHandler(SSLConfig.NO_SSL_CONFIG, (req, ch, t) -> {});

        final Exception ex = assertThrows(Exception.class, () -> handler.messageReceived(request, channel, task));

        assertSame(unverified, errorHandler.loggedError);
        assertSame(ex, channel.sentException);
    }

    @Test
    public void testRealHandshakenSslHandlerPopulatesTransientsAndIsolatesDownstreamFailures() throws Exception {
        final SslHandler serverSslHandler = performLoopbackHandshake();
        channel.withAttribute("ssl_server", serverSslHandler);
        final String expectedPrincipal = principalExtractor.extractPrincipal(nodeCertChain[0], PrincipalExtractor.Type.TRANSPORT);
        final IllegalStateException downstreamError = new IllegalStateException("downstream failure");

        final SecuritySSLRequestHandler<TransportRequest> handler = createSslOnlyHandler(SSLConfig.NO_SSL_CONFIG, (req, ch, t) -> {
            assertEquals(expectedPrincipal, threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_PRINCIPAL));
            final X509Certificate[] peerCerts = threadContext.getTransient(SecuritySSLRequestHandler.PEER_CERTIFICATES_TRANSIENT);
            final X509Certificate[] localCerts = threadContext.getTransient(SecuritySSLRequestHandler.LOCAL_CERTIFICATES_TRANSIENT);
            assertNotNull(peerCerts);
            assertNotNull(localCerts);
            assertEquals(nodeCertChain[0].getSubjectX500Principal(), peerCerts[0].getSubjectX500Principal());
            assertEquals(nodeCertChain[0].getSubjectX500Principal(), localCerts[0].getSubjectX500Principal());
            assertNotNull(threadContext.getTransient(SecuritySSLRequestHandler.PROTOCOL_TRANSIENT));
            assertNotNull(threadContext.getTransient(SecuritySSLRequestHandler.CIPHER_TRANSIENT));
            throw downstreamError;
        });

        final IllegalStateException thrown = assertThrows(
            IllegalStateException.class,
            () -> handler.messageReceived(request, channel, task)
        );

        assertSame(downstreamError, thrown);
        assertNull(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_PRINCIPAL));
        assertNull(threadContext.getTransient(SecuritySSLRequestHandler.PEER_CERTIFICATES_TRANSIENT));
        assertNull(errorHandler.loggedError);
    }

    @Test
    public void testFullSecurityDualModeBypassPopulatesFallbackContextAndDelegates() throws Exception {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice"));
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createFullSecurityHandler(DUAL_MODE_SSL_CONFIG, (req, ch, t) -> {
            invoked.set(true);
            assertEquals(REMOTE_ADDRESS, threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS));
            assertEquals(Origin.TRANSPORT.toString(), threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN));
            assertEquals(
                Boolean.TRUE,
                threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST)
            );
        });

        handler.messageReceived(request, channel, newTask("internal:cluster/coordination/join"));

        assertTrue(invoked.get());
        assertNull(channel.sentException);
        assertNull(threadContext.getTransient(ConfigConstants.SECURITY_SSL_DUAL_MODE_SKIP_SECURITY));
    }

    @Test
    public void testFullSecurityRejectsInternalAndShardActionsFromNonNodeCertificate() throws Exception {
        channel = new RecordingTransportChannel("stream-transport").withAttribute(
            "ssl_session",
            new TestSslSession(clientCertChain, nodeCertChain, null)
        );
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createFullSecurityHandler(
            SSLConfig.NO_SSL_CONFIG,
            (req, ch, t) -> invoked.set(true)
        );

        handler.messageReceived(request, channel, newTask("indices:data/read/search[phase/query]"));

        assertFalse(invoked.get());
        assertEquals("indices:data/read/search[phase/query]", auditLog.missingPrivilegeAction);
        assertTrue(channel.sentException instanceof OpenSearchSecurityException);
        assertTrue(channel.sentException.getMessage().contains("Internal or shard requests not allowed"));
    }

    @Test
    public void testFullSecurityRejectsMissingSslPrincipalOnCustomNetworkChannel() throws Exception {
        channel = new RecordingTransportChannel("custom-network");
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createFullSecurityHandler(
            SSLConfig.NO_SSL_CONFIG,
            (req, ch, t) -> invoked.set(true)
        );

        handler.messageReceived(request, channel, task);

        assertFalse(invoked.get());
        assertEquals(ACTION, auditLog.sslExceptionAction);
        assertNotNull(auditLog.sslException);
        assertTrue(channel.sentException instanceof OpenSearchSecurityException);
    }

    @Test
    public void testFullSecurityRejectsNonNodeCertificateWithWrongNodeCertError() throws Exception {
        channel = new RecordingTransportChannel("stream-transport").withAttribute(
            "ssl_session",
            new TestSslSession(clientCertChain, nodeCertChain, null)
        );
        final String clientDn = principalExtractor.extractPrincipal(clientCertChain[0], PrincipalExtractor.Type.TRANSPORT);
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final SecuritySSLRequestHandler<TransportRequest> handler = createFullSecurityHandler(
            SSLConfig.NO_SSL_CONFIG,
            (req, ch, t) -> invoked.set(true)
        );

        handler.messageReceived(request, channel, task);

        assertFalse(invoked.get());
        assertNotNull(channel.sentException);
        assertTrue(channel.sentException.getMessage().contains(clientDn));
    }

    @Test
    public void testFullSecurityMarksLocalAndRemoteClusterNodeTrust() throws Exception {
        channel = new RecordingTransportChannel("stream-transport").withAttribute(
            "ssl_session",
            new TestSslSession(nodeCertChain, nodeCertChain, null)
        );
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            threadContext.putHeader("_opendistro_security_remotecn", "local-cluster");
            final AtomicBoolean localVerified = new AtomicBoolean(false);
            final SecuritySSLRequestHandler<TransportRequest> localHandler = createFullSecurityHandler(
                SSLConfig.NO_SSL_CONFIG,
                (req, ch, t) -> {
                    localVerified.set(true);
                    assertEquals(
                        Boolean.TRUE,
                        threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST)
                    );
                    assertNull(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST));
                    assertArrayEquals(nodeCertChain, threadContext.getTransient(SecuritySSLRequestHandler.PEER_CERTIFICATES_TRANSIENT));
                }
            );
            localHandler.messageReceived(request, channel, task);
            assertTrue(localVerified.get());
        }

        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            threadContext.putHeader("_opendistro_security_remotecn", "remote-cluster");
            final AtomicBoolean remoteVerified = new AtomicBoolean(false);
            final SecuritySSLRequestHandler<TransportRequest> remoteHandler = createFullSecurityHandler(
                SSLConfig.NO_SSL_CONFIG,
                (req, ch, t) -> {
                    remoteVerified.set(true);
                    assertEquals(
                        Boolean.TRUE,
                        threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST)
                    );
                    assertNull(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST));
                }
            );
            remoteHandler.messageReceived(request, channel, task);
            assertTrue(remoteVerified.get());
        }
    }

    private SecuritySSLRequestHandler<TransportRequest> createSslOnlyHandler(
        SSLConfig sslConfig,
        TransportRequestHandler<TransportRequest> nextHandler
    ) {
        return new SecuritySSLRequestHandler<>(ACTION, nextHandler, threadPool, principalExtractor, sslConfig, errorHandler);
    }

    private SecuritySSLRequestHandler<TransportRequest> createFullSecurityHandler(
        SSLConfig sslConfig,
        TransportRequestHandler<TransportRequest> nextHandler
    ) {
        return new SecuritySSLRequestHandler<>(
            ACTION,
            nextHandler,
            threadPool,
            principalExtractor,
            sslConfig,
            errorHandler,
            auditLog,
            requestEvaluator,
            clusterService,
            () -> null
        );
    }

    private static Task newTask(String action) {
        return new Task(1L, "transport", action, "", TaskId.EMPTY_TASK_ID, Map.of());
    }

    private static X509Certificate[] loadCertificates(String classpathResource) throws Exception {
        try (FileInputStream fis = new FileInputStream(FileHelper.getAbsoluteFilePathFromClassPath(classpathResource).toFile())) {
            return CertificateFactory.getInstance("X.509")
                .generateCertificates(fis)
                .stream()
                .map(X509Certificate.class::cast)
                .toArray(X509Certificate[]::new);
        }
    }

    private static SslHandler performLoopbackHandshake() {
        final SSLEngine server = sslSettingsManager.sslContextHandler(CertType.TRANSPORT).orElseThrow().createSSLEngine();
        final SSLEngine client = sslSettingsManager.sslContextHandler(CertType.TRANSPORT_CLIENT).orElseThrow().createSSLEngine();
        final SslHandler serverHandler = new SslHandler(server);
        final SslHandler clientHandler = new SslHandler(client);
        final EmbeddedChannel clientChannel = new EmbeddedChannel(clientHandler);
        final EmbeddedChannel serverChannel = new EmbeddedChannel(serverHandler);
        try {
            boolean progressed = true;
            while (progressed) {
                final boolean toServer = forwardOutbound(clientChannel, serverChannel);
                final boolean toClient = forwardOutbound(serverChannel, clientChannel);
                progressed = toServer || toClient;
            }
            return serverHandler;
        } finally {
            clientChannel.finishAndReleaseAll();
            serverChannel.finishAndReleaseAll();
        }
    }

    private static boolean forwardOutbound(EmbeddedChannel source, EmbeddedChannel target) {
        boolean moved = false;
        for (Object msg = source.readOutbound(); msg != null; msg = source.readOutbound()) {
            target.writeInbound(msg);
            moved = true;
        }
        return moved;
    }

    private static final class RecordingTransportChannel implements TransportChannel {
        private final String channelType;
        private final Map<String, Object> attributes = new HashMap<>();
        private Exception sentException;

        private RecordingTransportChannel(String channelType) {
            this.channelType = channelType;
        }

        private RecordingTransportChannel withAttribute(String key, Object value) {
            attributes.put(key, value);
            return this;
        }

        @Override
        public String getProfileName() {
            return "default";
        }

        @Override
        public String getChannelType() {
            return channelType;
        }

        @Override
        public void sendResponse(TransportResponse response) {}

        @Override
        public void sendResponse(Exception error) {
            this.sentException = error;
        }

        @Override
        public <T> Optional<T> get(String name, Class<T> clazz) {
            final Object value = attributes.get(name);
            return clazz.isInstance(value) ? Optional.of(clazz.cast(value)) : Optional.empty();
        }
    }

    private static final class RecordingSslExceptionHandler implements SslExceptionHandler {
        private Throwable loggedError;
        private String loggedAction;

        @Override
        public void logError(Throwable t, TransportRequest request, String action, Task task, int type) {
            this.loggedError = t;
            this.loggedAction = action;
        }
    }

    private static final class RecordingAuditLog extends NullAuditLog {
        private String missingPrivilegeAction;
        private Throwable sslException;
        private String sslExceptionAction;

        @Override
        public void logMissingPrivileges(String privilege, TransportRequest request, Task task) {
            this.missingPrivilegeAction = privilege;
        }

        @Override
        public void logSSLException(TransportRequest request, Throwable t, String action, Task task) {
            this.sslException = t;
            this.sslExceptionAction = action;
        }
    }

    private static final class TestSslSession implements SSLSession {
        private final Certificate[] peerCertificates;
        private final Certificate[] localCertificates;
        private final SSLPeerUnverifiedException peerException;

        private TestSslSession(Certificate[] peerCertificates, Certificate[] localCertificates, SSLPeerUnverifiedException peerException) {
            this.peerCertificates = peerCertificates;
            this.localCertificates = localCertificates;
            this.peerException = peerException;
        }

        @Override
        public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
            if (peerException != null) {
                throw peerException;
            }
            return peerCertificates;
        }

        @Override
        public Certificate[] getLocalCertificates() {
            return localCertificates;
        }

        @Override
        public String getCipherSuite() {
            return "TLS_AES_256_GCM_SHA384";
        }

        @Override
        public String getProtocol() {
            return "TLSv1.3";
        }

        @Override
        public byte[] getId() {
            return new byte[0];
        }

        @Override
        public SSLSessionContext getSessionContext() {
            return null;
        }

        @Override
        public long getCreationTime() {
            return 0;
        }

        @Override
        public long getLastAccessedTime() {
            return 0;
        }

        @Override
        public void invalidate() {}

        @Override
        public boolean isValid() {
            return true;
        }

        @Override
        public void putValue(String name, Object value) {}

        @Override
        public Object getValue(String name) {
            return null;
        }

        @Override
        public void removeValue(String name) {}

        @Override
        public String[] getValueNames() {
            return new String[0];
        }

        @Override
        public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
            if (peerException != null) {
                throw peerException;
            }
            return ((X509Certificate) peerCertificates[0]).getSubjectX500Principal();
        }

        @Override
        public Principal getLocalPrincipal() {
            return ((X509Certificate) localCertificates[0]).getSubjectX500Principal();
        }

        @Override
        public String getPeerHost() {
            return "127.0.0.1";
        }

        @Override
        public int getPeerPort() {
            return 9300;
        }

        @Override
        public int getPacketBufferSize() {
            return 16384;
        }

        @Override
        public int getApplicationBufferSize() {
            return 16384;
        }
    }
}
