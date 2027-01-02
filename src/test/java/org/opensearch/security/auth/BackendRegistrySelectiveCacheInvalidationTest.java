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

package org.opensearch.security.auth;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import javax.net.ssl.SSLEngine;

import com.google.common.collect.ImmutableMultimap;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.http.HTTPBasicAuthenticator;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.securityconf.DynamicConfigModel;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class BackendRegistrySelectiveCacheInvalidationTest {

    @Mock
    private ThreadPool threadPool;

    @Mock
    private AuditLog auditLog;

    @Mock
    private XFFResolver xffResolver;

    @Mock
    private AdminDNs adminDns;

    @Mock
    private ClusterInfoHolder clusterInfoHolder;

    private BackendRegistry backendRegistry;
    private AuthenticationBackend backend;

    @Before
    public void setUp() throws Exception {
        MockitoAnnotations.openMocks(this);

        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        when(adminDns.isAdmin(any())).thenReturn(false);
        when(adminDns.isAdminDN(any())).thenReturn(false);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        when(clusterInfoHolder.hasClusterManager()).thenReturn(true);
        when(xffResolver.resolve(any())).thenReturn(new TransportAddress(new InetSocketAddress("127.0.0.1", 9200)));

        backendRegistry = new BackendRegistry(
            Settings.EMPTY,
            adminDns,
            xffResolver,
            auditLog,
            threadPool,
            clusterInfoHolder,
            new PasswordVerificationThrottle(Settings.EMPTY)
        );

        backend = mock(AuthenticationBackend.class);
        when(backend.getType()).thenReturn("internal");
        when(backend.authenticate(any())).thenAnswer(invocation -> {
            AuthenticationContext context = invocation.getArgument(0);
            return new User(context.getCredentials().getUsername());
        });

        publishConfig(null);
        authenticate("alice");
        authenticate("bob");
        verify(backend, times(2)).authenticate(any());
    }

    @Test
    public void updatingOneInternalUserKeepsUnrelatedUsersCached() throws Exception {
        publishConfig(new String[] { "alice" });

        authenticate("alice");
        authenticate("bob");

        verify(backend, times(3)).authenticate(any());
    }

    @Test
    public void patchingSeveralInternalUsersInvalidatesOnlyThoseUsers() throws Exception {
        authenticate("carol");
        verify(backend, times(3)).authenticate(any());

        publishConfig(new String[] { "alice", "bob" });

        authenticate("alice");
        authenticate("bob");
        authenticate("carol");

        verify(backend, times(5)).authenticate(any());
    }

    @Test
    public void unknownEntitySetInvalidatesTheEntireUserCache() throws Exception {
        publishConfig(null);

        authenticate("alice");
        authenticate("bob");

        verify(backend, times(4)).authenticate(any());
    }

    @Test
    public void emptyEntitySetInvalidatesTheEntireUserCache() throws Exception {
        publishConfig(new String[0]);

        authenticate("alice");
        authenticate("bob");

        verify(backend, times(4)).authenticate(any());
    }

    private void publishConfig(final String[] usersToInvalidate) {
        DynamicConfigModel dcm = mock(DynamicConfigModel.class);
        when(dcm.isAnonymousAuthenticationEnabled()).thenReturn(false);
        when(dcm.getRestAuthDomains()).thenReturn(
            new TreeSet<>(List.of(new AuthDomain(backend, new HTTPBasicAuthenticator(Settings.EMPTY, null), false, 1)))
        );
        when(dcm.getRestAuthorizers()).thenReturn(Collections.emptySet());
        when(dcm.getIpAuthFailureListeners()).thenReturn(List.of());
        when(dcm.getAuthBackendFailureListeners()).thenReturn(ImmutableMultimap.of());
        when(dcm.getIpClientBlockRegistries()).thenReturn(List.of());
        when(dcm.getAuthBackendClientBlockRegistries()).thenReturn(ImmutableMultimap.of());
        when(dcm.getHostsResolverMode()).thenReturn("ip-only");
        when(dcm.getUserCacheInvalidationUsers()).thenReturn(usersToInvalidate);
        backendRegistry.onDynamicConfigModelChanged(dcm);
    }

    private void authenticate(final String username) {
        try (ThreadContext.StoredContext ignored = threadPool.getThreadContext().stashContext()) {
            TestSecurityRequestChannel request = requestWithBasicAuth(username, "password");
            assertTrue(backendRegistry.authenticate(request));
        }
    }

    private TestSecurityRequestChannel requestWithBasicAuth(String username, String password) {
        String credentials = username + ":" + password;
        String encodedCredentials = Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
        return new TestSecurityRequestChannel(Map.of("Authorization", "Basic " + encodedCredentials));
    }

    private static class TestSecurityRequestChannel implements SecurityRequestChannel {

        private final Map<String, List<String>> headers;
        private final InetSocketAddress remoteAddress = new InetSocketAddress("127.0.0.1", 9200);
        private SecurityResponse queuedResponse;

        TestSecurityRequestChannel(Map<String, String> headers) {
            this.headers = new HashMap<>();
            for (Map.Entry<String, String> header : headers.entrySet()) {
                this.headers.put(header.getKey(), List.of(header.getValue()));
            }
        }

        @Override
        public Map<String, List<String>> getHeaders() {
            return headers;
        }

        @Override
        public SSLEngine getSSLEngine() {
            return null;
        }

        @Override
        public String path() {
            return "/";
        }

        @Override
        public RestRequest.Method method() {
            return RestRequest.Method.GET;
        }

        @Override
        public Optional<InetSocketAddress> getRemoteAddress() {
            return Optional.of(remoteAddress);
        }

        @Override
        public String uri() {
            return "/";
        }

        @Override
        public Map<String, String> params() {
            return Collections.emptyMap();
        }

        @Override
        public Set<String> getUnconsumedParams() {
            return Collections.emptySet();
        }

        @Override
        public void queueForSending(SecurityResponse response) {
            queuedResponse = response;
        }

        @Override
        public Optional<SecurityResponse> getQueuedResponse() {
            return Optional.ofNullable(queuedResponse);
        }
    }
}
