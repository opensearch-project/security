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

import java.net.InetAddress;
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

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.auth.limiting.AddressBasedRateLimiter;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.http.HTTPBasicAuthenticator;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.securityconf.DynamicConfigModel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.opensearch.security.auth.http.saml.HTTPSamlAuthenticator.SAML_TYPE;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class BackendRegistryTest {

    private static final String REJECTED_SUBJECT = "plugin:attacker";
    private static final String REJECTED_REASON = AuthenticationFailureReason.RESERVED_SUBJECT_PREFIX.name();

    private static final InetAddress CLIENT_ADDRESS = new InetSocketAddress("127.0.0.1", 9200).getAddress();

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

    /** Registered as both the ip auth failure listener and the ip client block registry. */
    private AddressBasedRateLimiter ipRateLimiter;

    @Before
    public void setUp() {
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

        // allowed_tries 1 so that a single notification blocks the address, which makes
        // "was the limiter armed?" answerable without driving a whole window of requests.
        ipRateLimiter = new AddressBasedRateLimiter(
            Settings.builder().put("allowed_tries", 1).put("time_window_seconds", 60).put("block_expiry_seconds", 180).build(),
            null
        );
    }

    @Test
    public void testReservedImpersonationUsernameIsRejected() throws Exception {
        configureAuthDomains(basicAuthDomain(acceptingBackend("testuser"), false, 1));
        when(adminDns.isRestImpersonationAllowed(eq("testuser"), any())).thenReturn(true);
        for (String username : List.of("plugin:example", "token:example")) {
            try (ThreadContext.StoredContext ignored = threadPool.getThreadContext().stashContext()) {
                TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "correct-password");
                request.headers.put("opendistro_security_impersonate_as", List.of(username));
                OpenSearchSecurityException exception = assertThrows(
                    OpenSearchSecurityException.class,
                    () -> backendRegistry.authenticate(request)
                );
                assertEquals(RestStatus.FORBIDDEN, exception.status());
                String prefix = username.substring(0, username.indexOf(':') + 1);
                assertEquals("Cannot impersonate a user with a reserved username prefix '" + prefix + "'", exception.getMessage());
                assertNull(threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER));
            }
        }
    }

    @Test
    public void testFailedBasicLoginBeforeSamlChallengeLogsFailedLogin() throws Exception {
        AuthDomain basicAuthDomain = basicAuthDomain(rejectingBackend(), false, 1);
        AuthDomain samlAuthDomain = samlAuthDomain(2);
        configureAuthDomains(basicAuthDomain, samlAuthDomain);

        TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "wrong-password");
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when Basic Auth backend rejects credentials", authenticated);
        assertTrue("SAML challenge should queue a redirect response", request.getQueuedResponse().isPresent());
        assertEquals("SAML challenge should return redirect response", 302, request.getQueuedResponse().get().getStatus());
        verify(auditLog).logFailedLogin(eq("testuser"), eq(false), isNull(), same(request));
    }

    @Test
    public void testSamlRedirectWithoutCredentialsDoesNotLogFailedLogin() {
        AuthDomain samlAuthDomain = samlAuthDomain(1);
        configureAuthDomains(samlAuthDomain);

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Collections.emptyMap());
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail while SAML redirects", authenticated);
        assertTrue("SAML challenge should queue a redirect response", request.getQueuedResponse().isPresent());
        assertEquals("SAML challenge should return redirect response", 302, request.getQueuedResponse().get().getStatus());
        verify(auditLog, never()).logFailedLogin(any(), anyBoolean(), any(), any());
    }

    @Test
    public void testNonSamlChallengeWithoutCredentialsLogsFailedLogin() {
        AuthDomain basicAuthDomain = basicAuthDomain(rejectingBackend(), true, 1);
        configureAuthDomains(basicAuthDomain);

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Collections.emptyMap());
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when Basic Auth credentials are missing", authenticated);
        assertTrue("Basic Auth challenge should queue a response", request.getQueuedResponse().isPresent());
        assertEquals("Basic Auth challenge should return unauthorized response", 401, request.getQueuedResponse().get().getStatus());
        verify(auditLog).logFailedLogin(eq("<NONE>"), eq(false), isNull(), same(request));
    }

    @Test
    public void testValidBasicLoginBeforeSamlChallengeDoesNotLogFailedLogin() throws Exception {
        AuthDomain basicAuthDomain = basicAuthDomain(acceptingBackend("testuser"), false, 1);
        AuthDomain samlAuthDomain = samlAuthDomain(2);
        configureAuthDomains(basicAuthDomain, samlAuthDomain);

        TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "correct-password");
        boolean authenticated = backendRegistry.authenticate(request);

        assertTrue("Authentication should succeed when Basic Auth backend accepts credentials", authenticated);
        assertFalse("Successful authentication should not queue a challenge response", request.getQueuedResponse().isPresent());
        verify(auditLog, never()).logFailedLogin(any(), anyBoolean(), any(), any());
    }

    @Test
    public void testFinalFailureWithoutChallengeLogsFailedLoginWithRejectedUsername() throws Exception {
        AuthDomain basicAuthDomain = basicAuthDomain(rejectingBackend(), false, 1);
        configureAuthDomains(basicAuthDomain);

        TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "wrong-password");
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when no auth domain accepts credentials", authenticated);
        assertTrue("Final failure should queue an unauthorized response", request.getQueuedResponse().isPresent());
        assertEquals("Final failure should return unauthorized response", 401, request.getQueuedResponse().get().getStatus());
        verify(auditLog).logFailedLogin(eq("testuser"), eq(false), isNull(), same(request));
    }

    @Test
    public void testBasicChallengeWithoutCredentialsDoesNotBlockClientAddress() throws Exception {
        AuthDomain basicAuthDomain = basicAuthDomain(rejectingBackend(), true, 1);
        configureAuthDomains(basicAuthDomain);

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Collections.emptyMap());
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when no credentials are presented", authenticated);
        assertEquals("Challenge should return unauthorized response", 401, request.getQueuedResponse().get().getStatus());
        assertFalse(
            "Challenging a request that presented no credentials must not block the client address",
            ipRateLimiter.isBlocked(CLIENT_ADDRESS)
        );
    }

    @Test
    public void testSamlRedirectWithoutCredentialsDoesNotBlockClientAddress() throws Exception {
        AuthDomain samlAuthDomain = samlAuthDomain(1);
        configureAuthDomains(samlAuthDomain);

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Collections.emptyMap());
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail while SAML redirects", authenticated);
        assertEquals("SAML challenge should return redirect response", 302, request.getQueuedResponse().get().getStatus());
        assertFalse("A SAML redirect must not block the client address", ipRateLimiter.isBlocked(CLIENT_ADDRESS));
    }

    @Test
    public void testUnauthenticatedChallengeDoesNotLockOutValidCredentials() throws Exception {
        // The user-visible consequence: with ip_rate_limiting configured, unauthenticated requests
        // exhausting allowed_tries used to block the client ADDRESS, so a subsequent request with
        // perfectly good credentials from that same address was refused, and so was every other
        // client sharing it.
        AuthDomain basicAuthDomain = basicAuthDomain(acceptingBackend("testuser"), true, 1);
        configureAuthDomains(basicAuthDomain);

        backendRegistry.authenticate(new TestSecurityRequestChannel(Collections.emptyMap()));

        // Each real request carries its own thread context; the remote-address transient can only
        // be written once per context.
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));

        TestSecurityRequestChannel withCredentials = requestWithBasicAuth("testuser", "correct-password");
        boolean authenticated = backendRegistry.authenticate(withCredentials);

        assertTrue("Valid credentials must still authenticate after an unauthenticated challenge", authenticated);
        assertFalse("No challenge response should be queued", withCredentials.getQueuedResponse().isPresent());
    }

    @Test
    public void testRejectedCredentialsBeforeSamlChallengeBlocksClientAddress() throws Exception {
        // The limiter must still do its job: credentials were presented and rejected, so this is a
        // real authentication failure and the address is tracked.
        AuthDomain basicAuthDomain = basicAuthDomain(rejectingBackend(), false, 1);
        AuthDomain samlAuthDomain = samlAuthDomain(2);
        configureAuthDomains(basicAuthDomain, samlAuthDomain);

        TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "wrong-password");
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when Basic Auth backend rejects credentials", authenticated);
        assertTrue("Rejected credentials must still block the client address", ipRateLimiter.isBlocked(CLIENT_ADDRESS));
    }

    @Test
    public void testNoChallengingDomainWithoutCredentialsDoesNotBlockClientAddress() throws Exception {
        // With no challenging domain the request skips every in-loop challenge and reaches the final failure path.
        AuthDomain basicAuthDomain = basicAuthDomain(rejectingBackend(), false, 1);
        configureAuthDomains(basicAuthDomain);

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Collections.emptyMap());
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when no credentials are presented", authenticated);
        assertEquals("Final failure should return unauthorized response", 401, request.getQueuedResponse().get().getStatus());
        assertFalse("A request that presented no credentials must not block the client address", ipRateLimiter.isBlocked(CLIENT_ADDRESS));
    }

    @Test
    public void testRejectedCredentialsWithoutChallengingDomainBlocksClientAddress() throws Exception {
        AuthDomain basicAuthDomain = basicAuthDomain(rejectingBackend(), false, 1);
        configureAuthDomains(basicAuthDomain);

        TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "wrong-password");
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when Basic Auth backend rejects credentials", authenticated);
        assertTrue("Rejected credentials must still block the client address", ipRateLimiter.isBlocked(CLIENT_ADDRESS));
    }

    @Test
    public void testTokenRejectedDuringExtractionBlocksClientAddress() throws Exception {
        // Token authenticators (JWT, on-behalf-of, API key) return no credentials for an invalid token.
        AuthDomain tokenAuthDomain = tokenAuthDomain(1);
        configureAuthDomains(tokenAuthDomain);

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Map.of("Authorization", "Bearer invalid-token"));
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail for an invalid token", authenticated);
        assertTrue("A rejected token must still block the client address", ipRateLimiter.isBlocked(CLIENT_ADDRESS));
    }

    @Test
    public void testRejectedCredentialOnChallengingDomainLogsAttemptedUser() throws Exception {
        AuthenticationBackend backend = rejectingBackend();
        configureAuthDomains(rejectedSubjectAuthDomain(backend, true, 1));

        TestSecurityRequestChannel request = requestWithBearerToken();
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("A rejected subject must not authenticate", authenticated);
        assertEquals("Challenge should return unauthorized response", 401, request.getQueuedResponse().get().getStatus());
        verify(auditLog).logFailedLogin(eq("<NONE>"), eq(false), isNull(), same(request), eq(REJECTED_SUBJECT), eq(REJECTED_REASON));
        verify(auditLog, never()).logFailedLogin(any(), anyBoolean(), any(), any());
        verify(backend, never()).authenticate(any());
        assertTrue("A rejected credential must still block the client address", ipRateLimiter.isBlocked(CLIENT_ADDRESS));
    }

    @Test
    public void testRejectedCredentialWithoutChallengingDomainLogsAttemptedUser() throws Exception {
        configureAuthDomains(rejectedSubjectAuthDomain(rejectingBackend(), false, 1));

        TestSecurityRequestChannel request = requestWithBearerToken();
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("A rejected subject must not authenticate", authenticated);
        assertEquals("Rejection should return unauthorized response", 401, request.getQueuedResponse().get().getStatus());
        verify(auditLog).logFailedLogin(eq("<NONE>"), eq(false), isNull(), same(request), eq(REJECTED_SUBJECT), eq(REJECTED_REASON));
        verify(auditLog, never()).logFailedLogin(any(), anyBoolean(), any(), any());
        assertTrue("A rejected credential must still block the client address", ipRateLimiter.isBlocked(CLIENT_ADDRESS));
    }

    @Test
    public void testRejectedCredentialFailsBeforeLaterSamlDomain() throws Exception {
        configureAuthDomains(rejectedSubjectAuthDomain(rejectingBackend(), false, 1), samlAuthDomain(2));

        TestSecurityRequestChannel request = requestWithBearerToken();
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("A rejected subject must not authenticate", authenticated);
        assertEquals("The later SAML domain must not be tried", 401, request.getQueuedResponse().get().getStatus());
        verify(auditLog).logFailedLogin(eq("<NONE>"), eq(false), isNull(), same(request), eq(REJECTED_SUBJECT), eq(REJECTED_REASON));
    }

    @Test
    public void testRejectedCredentialDoesNotReplaceCredentialsFromEarlierDomain() throws Exception {
        configureAuthDomains(basicAuthDomain(rejectingBackend(), false, 1), rejectedSubjectAuthDomain(rejectingBackend(), false, 2));

        TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "wrong-password");
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("Authentication should fail when every domain rejects", authenticated);
        verify(auditLog).logFailedLogin(eq("testuser"), eq(false), isNull(), same(request), eq(REJECTED_SUBJECT), eq(REJECTED_REASON));
    }

    @Test
    public void testRejectedCredentialFailsWithoutTryingLaterDomains() throws Exception {
        AuthenticationBackend laterBackend = acceptingBackend("testuser");
        configureAuthDomains(rejectedSubjectAuthDomain(rejectingBackend(), false, 1), basicAuthDomain(laterBackend, false, 2));

        TestSecurityRequestChannel request = requestWithBasicAuth("testuser", "correct-password");
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("An explicit rejection fails the request", authenticated);
        verify(laterBackend, never()).authenticate(any());
        verify(auditLog).logFailedLogin(eq("<NONE>"), eq(false), isNull(), same(request), eq(REJECTED_SUBJECT), eq(REJECTED_REASON));
    }

    @Test
    public void testRejectedCredentialWithoutAuthorizationHeaderDoesNotBlockClientAddress() throws Exception {
        // A proxy user header is set by the trusted proxy, so counting it would block the proxy's address for every client
        configureAuthDomains(rejectedSubjectAuthDomain(rejectingBackend(), false, 1));

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Map.of("x-proxy-user", REJECTED_SUBJECT));
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("A rejected subject must not authenticate", authenticated);
        verify(auditLog).logFailedLogin(eq("<NONE>"), eq(false), isNull(), same(request), eq(REJECTED_SUBJECT), eq(REJECTED_REASON));
        assertFalse(
            "A rejected credential without an Authorization header must not block the address",
            ipRateLimiter.isBlocked(CLIENT_ADDRESS)
        );
    }

    @Test
    public void testRejectedCredentialIsNotTreatedAsAnonymousLogin() throws Exception {
        // A credential was presented and explicitly rejected, so the request fails even with anonymous auth enabled
        configureAuthDomains(true, rejectedSubjectAuthDomain(rejectingBackend(), true, 1));

        TestSecurityRequestChannel request = new TestSecurityRequestChannel(Map.of("x-proxy-user", REJECTED_SUBJECT));
        boolean authenticated = backendRegistry.authenticate(request);

        assertFalse("A rejected credential must not fall back to anonymous login", authenticated);
        assertEquals("Rejection should return unauthorized response", 401, request.getQueuedResponse().get().getStatus());
        verify(auditLog).logFailedLogin(eq("<NONE>"), eq(false), isNull(), same(request), eq(REJECTED_SUBJECT), eq(REJECTED_REASON));
    }

    private void configureAuthDomains(AuthDomain... authDomains) {
        configureAuthDomains(false, authDomains);
    }

    private void configureAuthDomains(boolean anonymousAuthEnabled, AuthDomain... authDomains) {
        DynamicConfigModel dcm = mock(DynamicConfigModel.class);
        when(dcm.isAnonymousAuthenticationEnabled()).thenReturn(anonymousAuthEnabled);
        when(dcm.getRestAuthDomains()).thenReturn(new TreeSet<>(List.of(authDomains)));
        when(dcm.getRestAuthorizers()).thenReturn(Collections.emptySet());
        when(dcm.getIpAuthFailureListeners()).thenReturn(List.of(ipRateLimiter));
        when(dcm.getAuthBackendFailureListeners()).thenReturn(ImmutableMultimap.of());
        when(dcm.getIpClientBlockRegistries()).thenReturn(List.of(ipRateLimiter));
        when(dcm.getAuthBackendClientBlockRegistries()).thenReturn(ImmutableMultimap.of());
        when(dcm.getHostsResolverMode()).thenReturn("ip-only");

        backendRegistry.onDynamicConfigModelChanged(dcm);
    }

    private AuthDomain basicAuthDomain(AuthenticationBackend backend, boolean challenge, int order) {
        return new AuthDomain(backend, new HTTPBasicAuthenticator(Settings.EMPTY, null), challenge, order);
    }

    private AuthDomain samlAuthDomain(int order) {
        HTTPAuthenticator samlAuthenticator = mock(HTTPAuthenticator.class);
        when(samlAuthenticator.getType()).thenReturn(SAML_TYPE);
        when(samlAuthenticator.reRequestAuthentication(any(), nullable(AuthCredentials.class))).thenReturn(
            Optional.of(new SecurityResponse(302, Map.of("Location", "/saml"), "Redirect"))
        );
        return new AuthDomain(rejectingBackend(), samlAuthenticator, true, order);
    }

    private AuthDomain tokenAuthDomain(int order) {
        HTTPAuthenticator tokenAuthenticator = mock(HTTPAuthenticator.class);
        when(tokenAuthenticator.getType()).thenReturn("jwt");
        return new AuthDomain(rejectingBackend(), tokenAuthenticator, false, order);
    }

    /** An authenticator that finds a credential but refuses its subject, as the JWT authenticators do for reserved prefixes. */
    private AuthDomain rejectedSubjectAuthDomain(AuthenticationBackend backend, boolean challenge, int order) {
        HTTPAuthenticator authenticator = mock(HTTPAuthenticator.class);
        when(authenticator.getType()).thenReturn("jwt");
        when(authenticator.extractCredentials(any(), any())).thenReturn(
            AuthCredentials.rejected(REJECTED_SUBJECT, AuthenticationFailureReason.RESERVED_SUBJECT_PREFIX)
        );
        when(authenticator.reRequestAuthentication(any(), nullable(AuthCredentials.class))).thenReturn(
            Optional.of(new SecurityResponse(401, "Unauthorized"))
        );
        return new AuthDomain(backend, authenticator, challenge, order);
    }

    private TestSecurityRequestChannel requestWithBearerToken() {
        return new TestSecurityRequestChannel(Map.of("Authorization", "Bearer signed-token"));
    }

    private AuthenticationBackend acceptingBackend(String username) throws Exception {
        AuthenticationBackend backend = mock(AuthenticationBackend.class);
        when(backend.getType()).thenReturn("internal");
        when(backend.authenticate(any())).thenReturn(new User(username));
        return backend;
    }

    private AuthenticationBackend rejectingBackend() {
        AuthenticationBackend backend = mock(AuthenticationBackend.class);
        when(backend.getType()).thenReturn("internal");
        when(backend.authenticate(any())).thenThrow(new OpenSearchSecurityException("Invalid credentials"));
        return backend;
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
