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
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLEngine;

import com.google.common.collect.ImmutableMultimap;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.internal.InternalAuthenticationBackend;
import org.opensearch.security.auth.limiting.AddressBasedRateLimiter;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.securityconf.DynamicConfigModel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import org.mockito.ArgumentCaptor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The limit on concurrent password verifications and the incorrect-credential cache: both apply only
 * while password verification throttling is enabled (off by default), the limit and the cache are
 * dynamic cluster settings, a rejected login answers 429 with Retry-After and counts against neither
 * the client address nor the user, and an unknown user name is handled like a wrong password for a
 * known one.
 */
public class BackendRegistryPasswordVerificationLimitTest {

    private static final String CLIENT_IP = "198.51.100.7";
    private static final String BODY = "Authentication service temporarily unavailable, please retry later";
    private static final Settings THROTTLING_ON = Settings.builder()
        .put(ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED, true)
        .build();

    private final ThreadPool threadPool = mock(ThreadPool.class);
    private final AuditLog auditLog = mock(AuditLog.class);
    private final XFFResolver xffResolver = mock(XFFResolver.class);
    private final AdminDNs adminDns = mock(AdminDNs.class);
    private final ClusterInfoHolder clusterInfoHolder = mock(ClusterInfoHolder.class);
    private final InternalAuthenticationBackend backend = mock(InternalAuthenticationBackend.class);
    private final AuthFailureListener backendListener = mock(AuthFailureListener.class);

    private final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
    private AddressBasedRateLimiter ipRateLimiter;
    private BackendRegistry registry;
    private ClusterSettings clusterSettings;
    private final CountDownLatch release = new CountDownLatch(1);

    @Before
    public void setUp() {
        when(adminDns.isAdmin(any())).thenReturn(false);
        when(adminDns.isAdminDN(any())).thenReturn(false);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        when(clusterInfoHolder.hasClusterManager()).thenReturn(true);
        when(xffResolver.resolve(any())).thenReturn(new TransportAddress(new InetSocketAddress(CLIENT_IP, 9200)));
        when(backend.getType()).thenReturn("internal");
        ipRateLimiter = new AddressBasedRateLimiter(
            Settings.builder().put("allowed_tries", 1).put("time_window_seconds", 60).put("block_expiry_seconds", 180).build(),
            null
        );
        registry = newRegistry(THROTTLING_ON);
    }

    @After
    public void tearDown() {
        release.countDown();
    }

    private BackendRegistry newRegistry(Settings settings) {
        BackendRegistry r = new BackendRegistry(settings, adminDns, xffResolver, auditLog, threadPool, clusterInfoHolder);
        clusterSettings = new ClusterSettings(
            settings,
            Set.of(
                SecuritySettings.CACHE_TTL_SETTING,
                SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING,
                SecuritySettings.MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING,
                SecuritySettings.INCORRECT_CREDENTIAL_CACHE_TTL_SETTING,
                SecuritySettings.INCORRECT_CREDENTIAL_CACHE_MAX_SIZE_SETTING
            )
        );
        r.registerClusterSettingsChangeListener(clusterSettings);
        configure(r);
        return r;
    }

    // --- settings ------------------------------------------------------------------------------

    @Test
    public void defaultLimitIsHalfTheProcessorsAndAtLeastTwo() {
        int expected = Math.max(2, Runtime.getRuntime().availableProcessors() / 2);
        assertEquals(expected, BackendRegistry.defaultMaxConcurrentPasswordVerifications());
        assertEquals(expected, registry.getMaxConcurrentPasswordVerifications());
    }

    @Test
    public void nodeSettingIsApplied() {
        BackendRegistry r = newRegistry(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 3).build()
        );
        assertEquals(3, r.getMaxConcurrentPasswordVerifications());
    }

    @Test
    public void valuesBelowMinusOneAreRejected() {
        Settings bad = Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, -2).build();
        assertThrows(IllegalArgumentException.class, () -> SecuritySettings.MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING.get(bad));
        assertThrows(
            IllegalArgumentException.class,
            () -> SecuritySettings.INCORRECT_CREDENTIAL_CACHE_TTL_SETTING.get(
                Settings.builder().put(ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_TTL_MINUTES, -1).build()
            )
        );
        assertThrows(IllegalArgumentException.class, () -> clusterSettings.validate(bad, true));
    }

    @Test
    public void settingsAreDynamic() {
        assertTrue(SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING.isDynamic());
        assertTrue(SecuritySettings.MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING.isDynamic());
        assertTrue(SecuritySettings.INCORRECT_CREDENTIAL_CACHE_TTL_SETTING.isDynamic());
        assertTrue(SecuritySettings.INCORRECT_CREDENTIAL_CACHE_MAX_SIZE_SETTING.isDynamic());
    }

    @Test
    public void liveUpdateChangesTheLimitDisablesItAndResetsToAuto() {
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build()
        );
        assertEquals(1, registry.getMaxConcurrentPasswordVerifications());
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 0).build()
        );
        assertEquals(0, registry.getMaxConcurrentPasswordVerifications());
        clusterSettings.applySettings(Settings.EMPTY);
        assertEquals(BackendRegistry.defaultMaxConcurrentPasswordVerifications(), registry.getMaxConcurrentPasswordVerifications());
    }

    // --- feature flag --------------------------------------------------------------------------

    @Test
    public void throttlingIsOffByDefault() throws Exception {
        assertFalse(SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING.get(Settings.EMPTY));
        registry = newRegistry(Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build());
        assertFalse(registry.isPasswordVerificationThrottlingEnabled());
        useLenientIpLimiter();
        blockLoginsOf("holder");
        when(backend.authenticate(contextOf("other"))).thenReturn(new User("other"));
        when(backend.authenticate(contextOf("tenant1"))).thenThrow(new InvalidCredentialsException("password does not match"));

        Thread holder = holdPermit();
        TestRequestChannel other = new TestRequestChannel("other", "secret");
        boolean authenticated = login(other);
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        release.countDown();
        holder.join(10_000);

        assertTrue("no limit while throttling is off: " + other.status(), authenticated);
        verify(backend, times(2)).authenticate(contextOf("tenant1"));
    }

    @Test
    public void throttlingCanBeToggledLive() throws Exception {
        registry = newRegistry(Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build());
        clusterSettings.applySettings(THROTTLING_ON);
        assertTrue(registry.isPasswordVerificationThrottlingEnabled());
        blockLoginsOf("holder");
        when(backend.authenticate(contextOf("other"))).thenReturn(new User("other"));

        Thread holder = holdPermit();
        TestRequestChannel throttled = new TestRequestChannel("other", "secret");
        assertFalse(login(throttled));
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED, false).build()
        );
        boolean authenticated = login(new TestRequestChannel("other", "secret"));
        release.countDown();
        holder.join(10_000);

        assertEquals(429, throttled.status());
        assertFalse(registry.isPasswordVerificationThrottlingEnabled());
        assertTrue("turning throttling off lifts the limit for new logins", authenticated);
    }

    // --- limiter -------------------------------------------------------------------------------

    @Test
    public void throttledLoginAnswers429WithRetryAfterAndLeavesTheIpUnblocked() throws Exception {
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build()
        );
        blockLoginsOf("holder");

        Thread holder = holdPermit();
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));
        release.countDown();
        holder.join(10_000);

        assertFalse("a capacity rejection must not block the client address", ipBlocked());
        assertEquals(429, request.status());
        assertEquals(List.of("1"), request.queued.getHeaders().get("Retry-After"));
        assertEquals(BODY, request.queued.getBody());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
        verify(backend, never()).authenticate(contextOf("other"));
    }

    @Test
    public void raisedLimitIsAppliedToNewLogins() throws Exception {
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build()
        );
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 2).build()
        );
        blockLoginsOf("first");
        blockLoginsOf("second");
        when(backend.authenticate(contextOf("third"))).thenReturn(new User("third"));

        // Both checks run at once only if the limit is 2, not 1; the third is over the limit of 2.
        Thread first = holdPermit("first");
        Thread second = holdPermit("second");
        TestRequestChannel request = new TestRequestChannel("third", "secret");
        boolean authenticated = login(request);
        release.countDown();
        first.join(10_000);
        second.join(10_000);

        assertFalse("a third concurrent check is over the raised limit of 2", authenticated);
        assertEquals(429, request.status());
    }

    @Test
    public void roleResolutionDoesNotHoldThePermit() throws Exception {
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build()
        );
        CountDownLatch inAuthz = new CountDownLatch(1);
        AuthorizationBackend authorizer = mock(AuthorizationBackend.class);
        when(authorizer.getType()).thenReturn("slow-authz");
        when(authorizer.addRoles(any(), any())).thenAnswer(invocation -> {
            User user = invocation.getArgument(0);
            if ("slow".equals(user.getName())) {
                inAuthz.countDown();
                assertTrue(release.await(10, TimeUnit.SECONDS));
            }
            return user;
        });
        configure(registry, Set.of(authorizer));
        when(backend.authenticate(contextOf("slow"))).thenReturn(new User("slow"));
        when(backend.authenticate(contextOf("other"))).thenReturn(new User("other"));

        Thread slow = new Thread(() -> login(new TestRequestChannel("slow", "secret")));
        slow.start();
        assertTrue("slow login did not reach role resolution", inAuthz.await(10, TimeUnit.SECONDS));
        boolean authenticated = login(new TestRequestChannel("other", "secret"));
        release.countDown();
        slow.join(10_000);

        assertTrue("a login resolving roles must not hold the only permit", authenticated);
    }

    @Test
    public void disabledLimiterDoesNotThrottle() throws Exception {
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 0).build()
        );
        blockLoginsOf("holder");
        when(backend.authenticate(contextOf("other"))).thenReturn(new User("other"));

        Thread holder = holdPermit();
        boolean authenticated = login(new TestRequestChannel("other", "secret"));
        release.countDown();
        holder.join(10_000);

        assertTrue(authenticated);
    }

    // --- failures, the incorrect-credential cache and the cache key ------------------------------

    @Test
    public void unknownUserAndWrongPasswordAreHandledAlike() throws Exception {
        useLenientIpLimiter();
        when(backend.authenticate(contextOf("ghost"))).thenThrow(new InvalidCredentialsException("ghost not found"));
        when(backend.authenticate(contextOf("tenant1"))).thenThrow(new InvalidCredentialsException("password does not match"));

        TestRequestChannel unknown = new TestRequestChannel("ghost", "secret");
        TestRequestChannel wrong = new TestRequestChannel("tenant1", "secret");
        assertFalse(login(unknown));
        assertFalse(login(wrong));

        assertEquals(unknown.status(), wrong.status());
        assertEquals(401, wrong.status());
        // one notification each, after the check: an unknown name is not counted earlier or more often
        verify(backendListener, times(1)).onAuthFailure(any(), argThatUser("ghost"), any());
        verify(backendListener, times(1)).onAuthFailure(any(), argThatUser("tenant1"), any());
    }

    @Test
    public void throttledUnknownAndKnownUsersNotifyNoListener() throws Exception {
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build()
        );
        blockLoginsOf("holder");

        Thread holder = holdPermit();
        TestRequestChannel unknown = new TestRequestChannel("ghost", "secret");
        TestRequestChannel known = new TestRequestChannel("tenant1", "secret");
        assertFalse(login(unknown));
        assertFalse(login(known));
        release.countDown();
        holder.join(10_000);

        assertEquals(429, unknown.status());
        assertEquals(429, known.status());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
    }

    @Test
    public void repeatedWrongPasswordIsAnsweredFromTheCacheAndStillCounted() throws Exception {
        useLenientIpLimiter();
        when(backend.authenticate(contextOf("tenant1"))).thenThrow(new InvalidCredentialsException("password does not match"));

        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));

        verify(backend, times(1)).authenticate(any());
        verify(backendListener, times(2)).onAuthFailure(any(), argThatUser("tenant1"), any());
    }

    @Test
    public void incorrectCredentialCacheCanBeDisabledLive() throws Exception {
        useLenientIpLimiter();
        when(backend.authenticate(contextOf("tenant1"))).thenThrow(new InvalidCredentialsException("password does not match"));
        clusterSettings.applySettings(Settings.builder().put(ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_TTL_MINUTES, 0).build());

        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        verify(backend, times(2)).authenticate(any());

        clusterSettings.applySettings(Settings.builder().put(ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_MAX_SIZE, 0).build());
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        verify(backend, times(3)).authenticate(any());
    }

    @Test
    public void cachedCredentialKeyHoldsNoPassword() throws Exception {
        useLenientIpLimiter();
        when(backend.authenticate(contextOf("tenant1"))).thenThrow(new InvalidCredentialsException("password does not match"));

        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));

        ArgumentCaptor<AuthenticationContext> context = ArgumentCaptor.forClass(AuthenticationContext.class);
        verify(backend).authenticate(context.capture());
        // The credentials handed to the backend are the cache key; their plaintext is gone after the check,
        // and they still match the same credentials through the digest.
        AuthCredentials key = context.getValue().getCredentials();
        assertNull(key.getPassword());
        assertEquals(new AuthCredentials("tenant1", "wrong".getBytes(StandardCharsets.UTF_8)), key);
    }

    @Test
    public void invalidatingAUserDropsTheirRememberedFailedChecks() throws Exception {
        useLenientIpLimiter();
        when(backend.authenticate(contextOf("tenant1"))).thenThrow(new InvalidCredentialsException("password does not match"));
        when(backend.authenticate(contextOf("tenant2"))).thenThrow(new InvalidCredentialsException("password does not match"));
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("tenant2", "wrong")));

        registry.invalidateUserCache(new String[] { "tenant1" });
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("tenant2", "wrong")));

        verify(backend, times(2)).authenticate(contextOf("tenant1"));
        verify(backend, times(1)).authenticate(contextOf("tenant2"));
    }

    @Test
    public void throttledLoginIsNotChallengedByALaterDomain() throws Exception {
        // basic (challenge: false) followed by a challenging domain that finds no credentials of its own
        HTTPAuthenticator challenging = mock(HTTPAuthenticator.class);
        when(challenging.getType()).thenReturn("saml");
        when(challenging.reRequestAuthentication(any(), any())).thenReturn(
            Optional.of(new SecurityResponse(401, Map.of("WWW-Authenticate", "X-Security-IdP"), "challenge"))
        );
        AuthenticationBackend challengingBackend = mock(AuthenticationBackend.class);
        when(challengingBackend.getType()).thenReturn("noop");
        configure(registry, new AuthDomain(challengingBackend, challenging, true, 1));
        clusterSettings.applySettings(
            Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1).build()
        );
        blockLoginsOf("holder");

        Thread holder = holdPermit();
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));
        release.countDown();
        holder.join(10_000);

        assertEquals(429, request.status());
        assertFalse("a capacity rejection must not block the client address", ipBlocked());
        verify(challenging, never()).reRequestAuthentication(any(), any());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
    }

    // --- harness -------------------------------------------------------------------------------

    /** Failure tests send several failed logins from one address; keep the IP limiter out of their way. */
    private void useLenientIpLimiter() {
        ipRateLimiter = new AddressBasedRateLimiter(
            Settings.builder().put("allowed_tries", 1000).put("time_window_seconds", 60).put("block_expiry_seconds", 180).build(),
            null
        );
        configure(registry);
    }

    private void configure(BackendRegistry r, AuthDomain... laterDomains) {
        configure(r, Collections.emptySet(), laterDomains);
    }

    private void configure(BackendRegistry r, Set<AuthorizationBackend> authorizers, AuthDomain... laterDomains) {
        HTTPAuthenticator authenticator = mock(HTTPAuthenticator.class);
        when(authenticator.getType()).thenReturn("basic");
        when(authenticator.extractCredentials(any(), any())).thenAnswer(invocation -> {
            TestRequestChannel request = invocation.getArgument(0);
            return new AuthCredentials(request.user, request.password.getBytes(StandardCharsets.UTF_8)).markComplete();
        });
        DynamicConfigModel dcm = mock(DynamicConfigModel.class);
        when(dcm.isAnonymousAuthenticationEnabled()).thenReturn(false);
        TreeSet<AuthDomain> domains = new TreeSet<>(List.of(new AuthDomain(backend, authenticator, false, 0)));
        domains.addAll(List.of(laterDomains));
        when(dcm.getRestAuthDomains()).thenReturn(domains);
        when(dcm.getRestAuthorizers()).thenReturn(authorizers);
        when(dcm.getIpAuthFailureListeners()).thenReturn(List.of(ipRateLimiter));
        when(dcm.getAuthBackendFailureListeners()).thenReturn(ImmutableMultimap.of(backend.getClass().getName(), backendListener));
        when(dcm.getIpClientBlockRegistries()).thenReturn(List.of(ipRateLimiter));
        when(dcm.getAuthBackendClientBlockRegistries()).thenReturn(ImmutableMultimap.of());
        when(dcm.getHostsResolverMode()).thenReturn("ip-only");
        r.onDynamicConfigModelChanged(dcm);
    }

    /** Logins of this user hold their permit until {@link #release} is counted down. */
    private void blockLoginsOf(String user) throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        holdersEntered.put(user, entered);
        when(backend.authenticate(contextOf(user))).thenAnswer(invocation -> {
            entered.countDown();
            assertTrue(release.await(10, TimeUnit.SECONDS));
            return new User(user);
        });
    }

    private final Map<String, CountDownLatch> holdersEntered = new ConcurrentHashMap<>();

    /** Starts a login of "holder" on another thread and waits until it holds a permit inside the backend. */
    private Thread holdPermit() throws Exception {
        return holdPermit("holder");
    }

    /** Starts a login of {@code user} on another thread and waits until it holds a permit inside the backend. */
    private Thread holdPermit(String user) throws Exception {
        Thread t = new Thread(() -> login(new TestRequestChannel(user, "secret")));
        t.start();
        assertTrue(user + " login did not reach the backend", holdersEntered.get(user).await(10, TimeUnit.SECONDS));
        return t;
    }

    /** One login in a fresh thread context, as each REST request gets. */
    private boolean login(TestRequestChannel request) {
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            return registry.authenticate(request);
        }
    }

    private static AuthenticationContext contextOf(String user) {
        return org.mockito.ArgumentMatchers.argThat(c -> c != null && user.equals(c.getCredentials().getUsername()));
    }

    private static AuthCredentials argThatUser(String user) {
        return org.mockito.ArgumentMatchers.argThat(c -> c != null && user.equals(c.getUsername()));
    }

    private boolean ipBlocked() throws Exception {
        return ipRateLimiter.isBlocked(InetAddress.getByName(CLIENT_IP));
    }

    private static final class TestRequestChannel implements SecurityRequestChannel {

        private final InetSocketAddress remoteAddress = new InetSocketAddress(CLIENT_IP, 43210);
        private final String user;
        private final String password;
        private SecurityResponse queued;

        private TestRequestChannel(String user, String password) {
            this.user = user;
            this.password = password;
        }

        int status() {
            return queued == null ? -1 : queued.getStatus();
        }

        @Override
        public Optional<InetSocketAddress> getRemoteAddress() {
            return Optional.of(remoteAddress);
        }

        @Override
        public Map<String, List<String>> getHeaders() {
            return Collections.emptyMap();
        }

        @Override
        public SSLEngine getSSLEngine() {
            return null;
        }

        @Override
        public String path() {
            return "/_cluster/health";
        }

        @Override
        public Method method() {
            return Method.GET;
        }

        @Override
        public String uri() {
            return path();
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
            if (queued != null) {
                throw new UnsupportedOperationException("Another response was already queued");
            }
            this.queued = response;
        }

        @Override
        public Optional<SecurityResponse> getQueuedResponse() {
            return Optional.ofNullable(queued);
        }
    }
}
