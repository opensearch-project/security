/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.transport;

import java.io.FileInputStream;
import java.net.InetSocketAddress;
import java.security.Principal;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;

import org.apache.lucene.search.BooleanClause;
import org.apache.lucene.search.Query;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import org.opensearch.action.OriginalIndices;
import org.opensearch.action.bulk.BulkItemRequest;
import org.opensearch.action.bulk.BulkShardRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.WriteRequest.RefreshPolicy;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.core.transport.TransportResponse;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.index.query.AbstractQueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryShardContext;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.internal.AliasFilter;
import org.opensearch.search.internal.ShardSearchRequest;
import org.opensearch.search.suggest.SuggestBuilder;
import org.opensearch.search.suggest.SuggestBuilders;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.NullAuditLog;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.dlsfls.DlsRequestHeadersUtil.DlsRequestHeader;
import org.opensearch.security.privileges.dlsfls.DlsRequestHeadersUtil.SingleValueDlsRequestHeader;
import org.opensearch.security.ssl.SslExceptionHandler;
import org.opensearch.security.ssl.transport.DefaultPrincipalExtractor;
import org.opensearch.security.ssl.transport.SSLConfig;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.security.user.User;
import org.opensearch.security.user.UserFactory;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportChannel;
import org.opensearch.transport.TransportRequest;
import org.opensearch.transport.TransportRequestHandler;

import tools.jackson.core.type.TypeReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class SecurityRequestHandlerTests {

    private static final String ACTION = "indices:data/read/search";
    private static final TransportAddress REMOTE_ADDRESS = new TransportAddress(new InetSocketAddress("127.0.0.1", 9300));

    private static X509Certificate[] nodeCertChain;

    private ThreadPool threadPool;
    private ThreadContext threadContext;
    private UserFactory userFactory;
    private RemoteClusterIdentityPolicy remoteClusterIdentityPolicy;
    private ClusterService clusterService;
    private TransportRequest request;
    private Task task;

    @BeforeClass
    public static void loadNodeCertificate() throws Exception {
        try (FileInputStream fis = new FileInputStream(FileHelper.getAbsoluteFilePathFromClassPath("ssl/reload/node.crt.pem").toFile())) {
            nodeCertChain = CertificateFactory.getInstance("X.509")
                .generateCertificates(fis)
                .stream()
                .map(X509Certificate.class::cast)
                .toArray(X509Certificate[]::new);
        }
    }

    @Before
    public void setUp() {
        final Settings settings = Settings.builder()
            .put("node.name", "security-handler-test")
            .put(ClusterName.CLUSTER_NAME_SETTING.getKey(), "local-cluster")
            .build();
        threadPool = new ThreadPool(settings);
        threadContext = threadPool.getThreadContext();
        userFactory = new UserFactory.Simple();
        remoteClusterIdentityPolicy = new RemoteClusterIdentityPolicy(true);
        clusterService = new ClusterService(settings, new ClusterSettings(settings, ClusterSettings.BUILT_IN_CLUSTER_SETTINGS), threadPool);
        request = new TransportRequest.Empty();
        request.remoteAddress(REMOTE_ADDRESS);
        task = new Task(1L, "transport", ACTION, "", TaskId.EMPTY_TASK_ID, Map.of());
    }

    @After
    public void tearDown() {
        clusterService.close();
        ThreadPool.terminate(threadPool, 5, TimeUnit.SECONDS);
    }

    @Test
    public void testDirectChannelPreservesTransientIdentityRestoresRolesValidationAndScopesTransients() throws Exception {
        final User alice = new User("alice");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, alice);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS, REMOTE_ADDRESS);
        threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES_VALIDATION_HEADER, "role_a,role_b");

        final AtomicReference<String> actionClassHeader = new AtomicReference<>();
        final SecurityRequestHandler<TransportRequest> handler = createHandler(true, (req, ch, t) -> {
            assertSame(alice, threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER));
            assertEquals("direct", threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE));
            assertEquals(ACTION, threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME));
            assertEquals("role_a,role_b", threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES_VALIDATION));
            actionClassHeader.set(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_INITIAL_ACTION_CLASS_HEADER));
            assertTrue(
                threadContext.getHeaders()
                    .entrySet()
                    .stream()
                    .anyMatch(
                        e -> e.getKey().startsWith(TransportHeaderConstants.ACTION_TRACE_HEADER_PREFIX)
                            && e.getValue().contains("DIR -> direct")
                    )
            );
        });

        handler.messageReceived(request, new SimpleTransportChannel("direct"), task);

        assertEquals(TransportRequest.Empty.class.getSimpleName(), actionClassHeader.get());
        assertNull(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE));
        assertNull(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME));
        assertTrue(
            threadContext.getHeaders()
                .entrySet()
                .stream()
                .anyMatch(
                    e -> e.getKey().startsWith(TransportHeaderConstants.ACTION_TRACE_HEADER_PREFIX)
                        && e.getValue().contains("FIN -> direct")
                )
        );
    }

    @Test
    public void testThrowsWhenChannelTypeIsNull() {
        final SecurityRequestHandler<TransportRequest> handler = createHandler(false, (req, ch, t) -> {});

        final RuntimeException ex = assertThrows(
            RuntimeException.class,
            () -> handler.messageReceived(request, new SimpleTransportChannel(null), task)
        );
        assertEquals("Can not determine channel type (null)", ex.getMessage());
    }

    @Test
    public void testNetworkChannelRestoresOriginDeserializesUserAndRecordsTrace() throws Exception {
        final User bob = new User("bob").withSecurityRoles(Set.of("readall"));
        threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN_HEADER, Origin.REST.toString());
        threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_USER_HEADER, bob.toSerializedBase64());
        threadContext.putHeader(TransportHeaderConstants.ACTION_TRACE_HEADER_PREFIX + "prior", "upstream-hop");

        final AtomicReference<User> restoredUser = new AtomicReference<>();
        final AtomicReference<String> nettiTrace = new AtomicReference<>();
        final SecurityRequestHandler<TransportRequest> handler = createHandler(true, (req, ch, t) -> {
            assertEquals(Origin.REST.toString(), threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN));
            assertEquals(REMOTE_ADDRESS, threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS));
            restoredUser.set(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER));
            nettiTrace.set(
                threadContext.getHeaders()
                    .entrySet()
                    .stream()
                    .filter(
                        e -> e.getKey().startsWith(TransportHeaderConstants.ACTION_TRACE_HEADER_PREFIX) && !e.getKey().endsWith("prior")
                    )
                    .map(Map.Entry::getValue)
                    .findFirst()
                    .orElse(null)
            );
        });

        handler.messageReceived(request, new SimpleTransportChannel("transport"), task);

        assertEquals("bob", restoredUser.get().getName());
        assertEquals(Set.of("readall"), restoredUser.get().getSecurityRoles());
        assertTrue(nettiTrace.get().contains("NETTI -> transport"));
        // NETTI trace excludes pre-existing trace headers to prevent quadratic header growth
        assertTrue(!nettiTrace.get().contains("upstream-hop"));
    }

    @Test
    public void testRestoresDlsRequestHeadersAndScopesDocumentAllowListToMatchingGet() throws Exception {
        final List<DlsRequestHeader> dlsHeaders = List.of(new SingleValueDlsRequestHeader("x-tenant", "engineering"));
        threadContext.putHeader(
            ConfigConstants.OPENSEARCH_SECURITY_DLS_REQUEST_HEADERS,
            DefaultObjectMapper.objectMapper().writerFor(new TypeReference<List<DlsRequestHeader>>() {
            }).writeValueAsString(dlsHeaders)
        );
        final DocumentAllowList allowList = new DocumentAllowList();
        allowList.add("books", "doc-1");
        allowList.applyTo(threadContext);

        final GetRequest allowedGet = new GetRequest("books", "doc-1");
        allowedGet.remoteAddress(REMOTE_ADDRESS);
        final AtomicReference<List<DlsRequestHeader>> observedDlsHeaders = new AtomicReference<>();
        final AtomicReference<String> observedAllowListIndex = new AtomicReference<>();

        final SecurityRequestHandler<TransportRequest> handler = createHandler(false, (req, ch, t) -> {
            observedDlsHeaders.set(threadContext.getTransient(ConfigConstants.OPENSEARCH_SECURITY_DLS_REQUEST_HEADERS));
            observedAllowListIndex.set(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_TRANSIENT));
        });

        handler.messageReceived(allowedGet, new SimpleTransportChannel("transport"), task);
        assertEquals(dlsHeaders, observedDlsHeaders.get());
        assertEquals("books", observedAllowListIndex.get());

        final GetRequest otherDocGet = new GetRequest("books", "doc-2");
        otherDocGet.remoteAddress(REMOTE_ADDRESS);
        handler.messageReceived(otherDocGet, new SimpleTransportChannel("transport"), task);
        assertNull(observedAllowListIndex.get());

        final SearchRequest searchRequest = new SearchRequest("books");
        searchRequest.remoteAddress(REMOTE_ADDRESS);
        handler.messageReceived(searchRequest, new SimpleTransportChannel("transport"), task);
        assertNull(observedAllowListIndex.get());
    }

    @Test
    public void testPopulatesShardSearchTransientsAndUnwrapsSingleItemBulkActionClass() throws Exception {
        final SearchSourceBuilder source = new SearchSourceBuilder().query(new StubJoinQueryBuilder("has_child"))
            .suggest(new SuggestBuilder().addSuggestion("s", SuggestBuilders.termSuggestion("title").text("opensearch")));
        final SearchRequest searchRequest = new SearchRequest("books").source(source).allowPartialSearchResults(false);
        final ShardSearchRequest shardSearchRequest = new ShardSearchRequest(
            new OriginalIndices(searchRequest),
            searchRequest,
            new ShardId("books", "_na_", 0),
            1,
            new AliasFilter(null, new String[0]),
            1.0f,
            0L,
            null,
            new String[0]
        );
        shardSearchRequest.remoteAddress(REMOTE_ADDRESS);

        final AtomicBoolean sawSuggest = new AtomicBoolean(false);
        final AtomicBoolean sawParentChild = new AtomicBoolean(false);
        final SecurityRequestHandler<TransportRequest> shardHandler = createHandler(false, (req, ch, t) -> {
            sawSuggest.set(Boolean.TRUE.equals(threadContext.getTransient("_opendistro_security_issuggest")));
            sawParentChild.set(
                Boolean.TRUE.equals(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_CONTAIN_PARENT_CHILD_QUERY))
            );
        });
        shardHandler.messageReceived(shardSearchRequest, new SimpleTransportChannel("transport"), task);
        assertTrue(sawSuggest.get());
        assertTrue(sawParentChild.get());

        final BulkShardRequest singleItemBulk = new BulkShardRequest(
            new ShardId("books", "_na_", 0),
            RefreshPolicy.NONE,
            new BulkItemRequest[] { new BulkItemRequest(0, new IndexRequest("books").id("1")) }
        );
        singleItemBulk.remoteAddress(REMOTE_ADDRESS);
        final AtomicReference<String> bulkActionClass = new AtomicReference<>();
        final SecurityRequestHandler<TransportRequest> bulkHandler = createHandler(
            false,
            (req, ch, t) -> bulkActionClass.set(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_INITIAL_ACTION_CLASS_HEADER))
        );
        bulkHandler.messageReceived(singleItemBulk, new SimpleTransportChannel("transport"), task);
        assertEquals(IndexRequest.class.getSimpleName(), bulkActionClass.get());
    }

    @Test
    public void testComposedSecurityInterceptorHandlerHandlesLocalAndRemoteClusterNodeRequests() throws Exception {
        final SecurityInterceptor interceptor = new SecurityInterceptor(
            Settings.EMPTY,
            threadPool,
            null,
            new NullAuditLog(),
            new DefaultPrincipalExtractor(),
            new DefaultInterClusterRequestEvaluator(Settings.builder().put(ConfigConstants.SECURITY_CERT_OID, "1.2.3.4.5.5").build()),
            clusterService,
            new SslExceptionHandler() {
            },
            new ClusterInfoHolder("local-cluster"),
            SSLConfig.NO_SSL_CONFIG,
            () -> false,
            userFactory,
            remoteClusterIdentityPolicy
        );

        final SimpleTransportChannel streamChannel = new SimpleTransportChannel("stream-transport").withAttribute(
            "ssl_session",
            new NodeCertSslSession(nodeCertChain)
        );
        final User sourceUser = new User("ccs-user").withSecurityRoles(Set.of("all_access"));

        // 1. Local cluster node request: preserves security roles and sets INTERCLUSTER_REQUEST
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            threadContext.putHeader("_opendistro_security_remotecn", "local-cluster");
            threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_USER_HEADER, sourceUser.toSerializedBase64());
            final AtomicReference<User> localUser = new AtomicReference<>();
            final TransportRequestHandler<TransportRequest> localComposed = interceptor.getHandler(ACTION, (req, ch, t) -> {
                assertEquals(
                    Boolean.TRUE,
                    threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST)
                );
                localUser.set(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER));
            });
            localComposed.messageReceived(request, streamChannel, task);
            assertEquals(Set.of("all_access"), localUser.get().getSecurityRoles());
            assertNull(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST));
        }

        // 2. Remote cluster node request: marks TRUSTED_CLUSTER_REQUEST before identity restoration so roles are stripped
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            threadContext.putHeader("_opendistro_security_remotecn", "remote-cluster");
            threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_USER_HEADER, sourceUser.toSerializedBase64());
            final AtomicReference<User> remoteUser = new AtomicReference<>();
            final TransportRequestHandler<TransportRequest> remoteComposed = interceptor.getHandler(ACTION, (req, ch, t) -> {
                assertEquals(
                    Boolean.TRUE,
                    threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST)
                );
                remoteUser.set(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER));
            });
            remoteComposed.messageReceived(request, streamChannel, task);
            assertEquals("ccs-user", remoteUser.get().getName());
            assertTrue(remoteUser.get().getSecurityRoles().isEmpty());
        }
    }

    private SecurityRequestHandler<TransportRequest> createHandler(
        boolean traceEnabled,
        TransportRequestHandler<TransportRequest> nextHandler
    ) {
        return new SecurityRequestHandler<>(nextHandler, threadPool, userFactory, remoteClusterIdentityPolicy, () -> traceEnabled);
    }

    private static final class SimpleTransportChannel implements TransportChannel {
        private final String channelType;
        private final Map<String, Object> attributes = new HashMap<>();

        private SimpleTransportChannel(String channelType) {
            this.channelType = channelType;
        }

        private SimpleTransportChannel withAttribute(String key, Object value) {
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
        public void sendResponse(Exception error) {}

        @Override
        public <T> Optional<T> get(String name, Class<T> clazz) {
            final Object value = attributes.get(name);
            return clazz.isInstance(value) ? Optional.of(clazz.cast(value)) : Optional.empty();
        }
    }

    private static final class StubJoinQueryBuilder extends AbstractQueryBuilder<StubJoinQueryBuilder> {
        private final String name;

        private StubJoinQueryBuilder(String name) {
            this.name = name;
        }

        @Override
        protected void doWriteTo(StreamOutput out) {}

        @Override
        protected void doXContent(XContentBuilder builder, Params params) {}

        @Override
        protected Query doToQuery(QueryShardContext context) {
            return null;
        }

        @Override
        protected boolean doEquals(StubJoinQueryBuilder other) {
            return name.equals(other.name);
        }

        @Override
        protected int doHashCode() {
            return name.hashCode();
        }

        @Override
        public String getWriteableName() {
            return name;
        }

        @Override
        public void visit(QueryBuilderVisitor visitor) {
            visitor.accept(this);
            visitor.getChildVisitor(BooleanClause.Occur.MUST);
        }
    }

    private static final class NodeCertSslSession implements SSLSession {
        private final Certificate[] certs;

        private NodeCertSslSession(Certificate[] certs) {
            this.certs = certs;
        }

        @Override
        public Certificate[] getPeerCertificates() {
            return certs;
        }

        @Override
        public Certificate[] getLocalCertificates() {
            return certs;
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
        public Principal getPeerPrincipal() {
            return ((X509Certificate) certs[0]).getSubjectX500Principal();
        }

        @Override
        public Principal getLocalPrincipal() {
            return ((X509Certificate) certs[0]).getSubjectX500Principal();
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
