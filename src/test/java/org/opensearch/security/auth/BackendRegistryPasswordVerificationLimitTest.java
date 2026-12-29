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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLEngine;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableMultimap;
import com.google.common.collect.ImmutableSet;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.internal.InternalAuthenticationBackend;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.auth.limiting.AddressBasedRateLimiter;
import org.opensearch.security.auth.limiting.UserNameBasedRateLimiter;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.securityconf.DynamicConfigModel;
import org.opensearch.security.securityconf.InternalUsersModel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import org.mockito.ArgumentCaptor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * How BackendRegistry handles a backend that throttles, with the internal backend and its
 * {@link PasswordVerificationThrottle}: a throttled login is still tried on the later domains and succeeds if one of
 * them authenticates it; otherwise it answers 429 with Retry-After. The throttled check counts against neither the
 * client address nor the user, a later domain that fails still notifies its own listeners, and no later domain
 * challenges the login. Role resolution runs outside the limit, a failed
 * check answered from the incorrect-credential cache still counts as a failure, flushing the cache of a user forgets
 * the failed checks of that user, and all of it applies only while password verification throttling is enabled (off by
 * default).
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
    private final PasswordHasher passwordHasher = mock(PasswordHasher.class);
    private final InternalUsersModel users = mock(InternalUsersModel.class);
    private final AuthFailureListener backendListener = mock(AuthFailureListener.class);

    /** Number of password checks per stored hash; the dummy hash of unknown users counts as one key. */
    private final Map<String, AtomicInteger> checks = new ConcurrentHashMap<>();
    /** Checks against these stored hashes signal entry and wait for {@link #release}. */
    private final Map<String, CountDownLatch> blockedHashes = new ConcurrentHashMap<>();
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<Thread> threads = new ArrayList<>();

    private final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
    private AddressBasedRateLimiter ipRateLimiter;
    private InternalAuthenticationBackend backend;
    private BackendRegistry registry;
    private ClusterSettings clusterSettings;

    @Before
    public void setUp() {
        when(adminDns.isAdmin(any())).thenReturn(false);
        when(adminDns.isAdminDN(any())).thenReturn(false);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        when(clusterInfoHolder.hasClusterManager()).thenReturn(true);
        when(xffResolver.resolve(any())).thenReturn(new TransportAddress(new InetSocketAddress(CLIENT_IP, 9200)));
        when(passwordHasher.getDummyHash()).thenReturn("$2y$dummy-hash");
        // A stored hash is "<user>:<password>", so the check is a string comparison.
        when(passwordHasher.check(any(), anyString())).thenAnswer(invocation -> {
            final String password = new String((char[]) invocation.getArgument(0));
            final String hash = invocation.getArgument(1);
            checks.computeIfAbsent(hash, h -> new AtomicInteger()).incrementAndGet();
            final CountDownLatch entered = blockedHashes.get(hash);
            if (entered != null) {
                entered.countDown();
                assertTrue(release.await(10, TimeUnit.SECONDS));
            }
            return hash.substring(hash.indexOf(':') + 1).equals(password);
        });
        for (String user : List.of("tenant1", "other", "holder", "first", "second", "third", "slow")) {
            addUser(user, "secret");
        }
        ipRateLimiter = new AddressBasedRateLimiter(
            Settings.builder().put("allowed_tries", 1).put("time_window_seconds", 60).put("block_expiry_seconds", 180).build(),
            null
        );
        registry = newRegistry(THROTTLING_ON);
    }

    @After
    public void tearDown() throws Exception {
        release.countDown();
        for (Thread t : threads) {
            t.join(10_000);
        }
    }

    private BackendRegistry newRegistry(Settings settings) {
        PasswordVerificationThrottle throttle = new PasswordVerificationThrottle(settings);
        backend = spy(new InternalAuthenticationBackend(passwordHasher, throttle));
        backend.onInternalUsersModelChanged(users);
        BackendRegistry r = new BackendRegistry(settings, adminDns, xffResolver, auditLog, threadPool, clusterInfoHolder, throttle);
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
        throttle.registerClusterSettingsChangeListener(clusterSettings);
        configure(r);
        return r;
    }

    // --- switch --------------------------------------------------------------------------------

    @Test
    public void throttlingIsOffByDefault() throws Exception {
        registry = newRegistry(limit(1));
        useLenientIpLimiter();

        holdPermit("holder");
        TestRequestChannel other = new TestRequestChannel("other", "secret");
        assertTrue("no limit while throttling is off: " + other.status(), login(other));
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));

        assertEquals("a repeated wrong password is checked again", 2, checksOf("tenant1"));
    }

    @Test
    public void throttlingCanBeToggledLive() throws Exception {
        registry = newRegistry(limit(1));
        clusterSettings.applySettings(Settings.builder().put(THROTTLING_ON).put(limit(1)).build());

        holdPermit("holder");
        TestRequestChannel throttled = new TestRequestChannel("other", "secret");
        assertFalse(login(throttled));
        clusterSettings.applySettings(limit(1));
        boolean authenticated = login(new TestRequestChannel("other", "secret"));

        assertEquals(429, throttled.status());
        assertTrue("turning throttling off lifts the limit for new logins", authenticated);
    }

    // --- 429 -----------------------------------------------------------------------------------

    @Test
    public void throttledLoginAnswers429WithRetryAfterAndLeavesTheIpUnblocked() throws Exception {
        clusterSettings.applySettings(limit(1));

        holdPermit("holder");
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));

        assertFalse("a capacity rejection must not block the client address", ipBlocked());
        assertEquals(429, request.status());
        assertEquals(List.of("1"), request.queued.getHeaders().get("Retry-After"));
        assertEquals(BODY, request.queued.getBody());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
        verify(auditLog, never()).logFailedLogin(any(), anyBoolean(), any(), any());
        assertEquals(0, checksOf("other"));
    }

    @Test
    public void anyBackendThatThrottlesGets429() throws Exception {
        AuthenticationBackend throttling = mock(AuthenticationBackend.class);
        when(throttling.getType()).thenReturn("custom");
        when(throttling.authenticate(any())).thenThrow(new AuthBackendThrottledException("custom backend busy"));
        HTTPAuthenticator authenticator = basicAuthenticator();
        AuthFailureListener listener = mock(AuthFailureListener.class);
        DynamicConfigModel dcm = dynamicConfig(
            new TreeSet<>(List.of(new AuthDomain(throttling, authenticator, false, 0))),
            Collections.emptySet(),
            ImmutableMultimap.of(throttling.getClass().getName(), listener)
        );
        registry.onDynamicConfigModelChanged(dcm);

        TestRequestChannel request = new TestRequestChannel("tenant1", "secret");
        assertFalse(login(request));

        assertEquals(429, request.status());
        assertEquals(List.of("1"), request.queued.getHeaders().get("Retry-After"));
        assertFalse(ipBlocked());
        verify(listener, never()).onAuthFailure(any(), any(), any());
    }

    @Test
    public void roleResolutionDoesNotHoldThePermit() throws Exception {
        clusterSettings.applySettings(limit(1));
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

        Thread slow = new Thread(() -> login(new TestRequestChannel("slow", "secret")));
        slow.start();
        threads.add(slow);
        assertTrue("slow login did not reach role resolution", inAuthz.await(10, TimeUnit.SECONDS));
        boolean authenticated = login(new TestRequestChannel("other", "secret"));

        assertTrue("a login resolving roles must not hold the only permit", authenticated);
    }

    @Test
    public void throttledUnknownAndKnownUsersNotifyNoListener() throws Exception {
        clusterSettings.applySettings(limit(1));

        holdPermit("holder");
        TestRequestChannel unknown = new TestRequestChannel("ghost", "secret");
        TestRequestChannel known = new TestRequestChannel("tenant1", "secret");
        assertFalse(login(unknown));
        assertFalse(login(known));

        assertEquals(429, unknown.status());
        assertEquals(429, known.status());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
    }

    @Test
    public void laterDomainAuthenticatesAThrottledLogin() throws Exception {
        clusterSettings.applySettings(limit(1));
        AuthenticationBackend second = secondBackend(true);
        AuthFailureListener secondListener = mock(AuthFailureListener.class);
        configureWithSecondDomain(new AuthDomain(second, basicAuthenticator(), false, 1), secondListener);

        holdPermit("holder");
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        boolean authenticated = login(request);

        assertTrue("the second domain authenticates the request, got " + request.status(), authenticated);
        assertNull("no response is sent: the request goes on", request.queued);
        assertEquals("the internal check did not run", 0, checksOf("other"));
        verify(second).authenticate(any());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
        verify(secondListener, never()).onAuthFailure(any(), any(), any());
        assertFalse(ipBlocked());
    }

    @Test
    public void throttledLoginThatALaterDomainFailsAnswers429() throws Exception {
        clusterSettings.applySettings(limit(1));
        AuthenticationBackend second = secondBackend(false);
        AuthFailureListener secondListener = mock(AuthFailureListener.class);
        // A challenging domain with credentials: without the throttle, its failure ends in its final challenge.
        HTTPAuthenticator challenging = basicAuthenticator();
        when(challenging.reRequestAuthentication(any(), any())).thenReturn(
            Optional.of(new SecurityResponse(401, Map.of("WWW-Authenticate", "Basic realm=\"OpenSearch Security\""), "challenge"))
        );
        configureWithSecondDomain(new AuthDomain(second, challenging, true, 1), secondListener);

        holdPermit("holder");
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));

        assertEquals(429, request.status());
        assertEquals(List.of("1"), request.queued.getHeaders().get("Retry-After"));
        assertEquals(BODY, request.queued.getBody());
        verify(second).authenticate(any());
        verify(challenging, never()).reRequestAuthentication(any(), any());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
        verify(secondListener, times(1)).onAuthFailure(any(), argThatUser("other"), any());
        // The later domain ran its check and failed: a failed login, as without the throttle. The IP limiter allows 1 try.
        assertTrue("the later domain's failure counts against the client address", ipBlocked());
        verify(auditLog, times(1)).logFailedLogin(eq("other"), eq(false), any(), any());
    }

    @Test
    public void throttledLoginThatAnEarlierDomainFailsIsAFailedLogin() throws Exception {
        clusterSettings.applySettings(limit(1));
        AuthenticationBackend first = secondBackend(false);
        AuthFailureListener firstListener = mock(AuthFailureListener.class);
        TreeSet<AuthDomain> domains = new TreeSet<>(
            List.of(new AuthDomain(first, basicAuthenticator(), false, 0), new AuthDomain(backend, basicAuthenticator(), false, 1))
        );
        registry.onDynamicConfigModelChanged(
            dynamicConfig(
                domains,
                Collections.emptySet(),
                ImmutableMultimap.of(backend.getClass().getName(), backendListener, first.getClass().getName(), firstListener)
            )
        );

        holdPermit("holder");
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));

        // Only the throttled domain is left out, whatever its place in the chain.
        assertEquals(429, request.status());
        assertEquals("the internal check did not run", 0, checksOf("other"));
        verify(firstListener, times(1)).onAuthFailure(any(), argThatUser("other"), any());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
        assertTrue("the earlier domain's failure counts against the client address", ipBlocked());
        verify(auditLog, times(1)).logFailedLogin(eq("other"), eq(false), any(), any());
    }

    @Test
    public void repeatedThrottledLoginsThatALaterDomainFailsBlockTheUserOnThatDomainOnly() throws Exception {
        useLenientIpLimiter();
        clusterSettings.applySettings(limit(1));
        AuthenticationBackend second = secondBackend(false);
        UserNameBasedRateLimiter secondUserLimiter = new UserNameBasedRateLimiter(
            Settings.builder().put("allowed_tries", 2).put("time_window_seconds", 60).put("block_expiry_seconds", 180).build(),
            null
        );
        TreeSet<AuthDomain> domains = new TreeSet<>(
            List.of(new AuthDomain(backend, basicAuthenticator(), false, 0), new AuthDomain(second, basicAuthenticator(), false, 1))
        );
        DynamicConfigModel dcm = dynamicConfig(
            domains,
            Collections.emptySet(),
            ImmutableMultimap.of(backend.getClass().getName(), backendListener, second.getClass().getName(), secondUserLimiter)
        );
        when(dcm.getAuthBackendClientBlockRegistries()).thenReturn(ImmutableMultimap.of(second.getClass().getName(), secondUserLimiter));
        registry.onDynamicConfigModelChanged(dcm);

        holdPermit("holder");
        List<Integer> statuses = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            TestRequestChannel request = new TestRequestChannel("other", "wrong");
            assertFalse(login(request));
            statuses.add(request.status());
        }

        assertTrue("the user is blocked on the later domain", secondUserLimiter.isBlocked("other"));
        verify(second, times(2)).authenticate(any()); // the third login skips the later domain
        // The internal domain still tries the user and is still throttled: 429 each time, not an answer for a blocked user.
        assertEquals(List.of(429, 429, 429), statuses);
        assertEquals("the internal check never ran", 0, checksOf("other"));
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
        // The first two are failed logins of the later domain. The third runs no check besides the throttled one: not counted.
        verify(auditLog, times(2)).logFailedLogin(eq("other"), eq(false), any(), any());
    }

    @Test
    public void throttledLoginIsNotReRequestedByALaterDomainWithIncompleteCredentials() throws Exception {
        clusterSettings.applySettings(limit(1));
        HTTPAuthenticator incomplete = mock(HTTPAuthenticator.class);
        when(incomplete.getType()).thenReturn("kerberos");
        when(incomplete.extractCredentials(any(), any())).thenAnswer(invocation -> new AuthCredentials("other"));
        when(incomplete.reRequestAuthentication(any(), any())).thenReturn(
            Optional.of(new SecurityResponse(401, Map.of("WWW-Authenticate", "Negotiate"), "challenge"))
        );
        AuthenticationBackend second = secondBackend(true);
        configure(registry, new AuthDomain(second, incomplete, false, 1));

        holdPermit("holder");
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));

        assertEquals(429, request.status());
        verify(incomplete, never()).reRequestAuthentication(any(), any());
        verify(second, never()).authenticate(any());
        assertFalse("a capacity rejection must not block the client address", ipBlocked());
    }

    @Test
    public void rejectedCredentialOfALaterDomainStillFailsAThrottledLogin() throws Exception {
        clusterSettings.applySettings(limit(1));
        HTTPAuthenticator rejecting = mock(HTTPAuthenticator.class);
        when(rejecting.getType()).thenReturn("jwt");
        when(rejecting.extractCredentials(any(), any())).thenReturn(
            AuthCredentials.rejected("reserved-subject", AuthenticationFailureReason.RESERVED_SUBJECT_PREFIX)
        );
        configure(registry, new AuthDomain(mock(AuthenticationBackend.class), rejecting, false, 1));

        holdPermit("holder");
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));

        // An explicit rejection is not a challenge: it fails the request as it would had the internal check run and failed.
        assertEquals(401, request.status());
    }

    @Test
    public void throttledLoginIsNotChallengedByALaterDomain() throws Exception {
        // basic (challenge: false) followed by a challenging domain that finds no credentials of its own: it is skipped
        HTTPAuthenticator challenging = mock(HTTPAuthenticator.class);
        when(challenging.getType()).thenReturn("saml");
        when(challenging.reRequestAuthentication(any(), any())).thenReturn(
            Optional.of(new SecurityResponse(401, Map.of("WWW-Authenticate", "X-Security-IdP"), "challenge"))
        );
        AuthenticationBackend challengingBackend = mock(AuthenticationBackend.class);
        when(challengingBackend.getType()).thenReturn("noop");
        configure(registry, new AuthDomain(challengingBackend, challenging, true, 1));
        clusterSettings.applySettings(limit(1));

        holdPermit("holder");
        TestRequestChannel request = new TestRequestChannel("other", "secret");
        assertFalse(login(request));

        assertEquals(429, request.status());
        assertFalse("a capacity rejection must not block the client address", ipBlocked());
        verify(challenging).extractCredentials(any(), any());
        verify(challenging, never()).reRequestAuthentication(any(), any());
        verify(backendListener, never()).onAuthFailure(any(), any(), any());
    }

    // --- failures and the incorrect-credential cache --------------------------------------------

    @Test
    public void unknownUserAndWrongPasswordAreHandledAlike() throws Exception {
        useLenientIpLimiter();

        TestRequestChannel unknown = new TestRequestChannel("ghost", "secret");
        TestRequestChannel wrong = new TestRequestChannel("tenant1", "wrong");
        assertFalse(login(unknown));
        assertFalse(login(wrong));

        assertEquals(unknown.status(), wrong.status());
        assertEquals(401, wrong.status());
        assertEquals(1, checksOfUnknownUsers());
        assertEquals(1, checksOf("tenant1"));
        // one notification each, after the check: an unknown name is not counted earlier or more often
        verify(backendListener, times(1)).onAuthFailure(any(), argThatUser("ghost"), any());
        verify(backendListener, times(1)).onAuthFailure(any(), argThatUser("tenant1"), any());
    }

    @Test
    public void repeatedWrongPasswordIsAnsweredFromTheCacheAndStillCounted() throws Exception {
        useLenientIpLimiter();

        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));

        assertEquals(1, checksOf("tenant1"));
        verify(backendListener, times(2)).onAuthFailure(any(), argThatUser("tenant1"), any());
    }

    @Test
    public void cachedCredentialKeyHoldsNoPassword() throws Exception {
        useLenientIpLimiter();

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
    public void userCacheFlushForgetsOnlyThatUsersFailedChecks() throws Exception {
        useLenientIpLimiter();
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("other", "wrong")));

        registry.invalidateUserCache(new String[] { "tenant1" });

        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertFalse(login(new TestRequestChannel("other", "wrong")));
        assertEquals("the flushed user's wrong password is checked again", 2, checksOf("tenant1"));
        assertEquals("the failed check of another user is still remembered", 1, checksOf("other"));
    }

    @Test
    public void failedCheckRunningDuringAUserCacheFlushIsNotRemembered() throws Exception {
        useLenientIpLimiter();
        // A wrong-password check of tenant1 is blocked inside the hash check ...
        CountDownLatch entered = new CountDownLatch(1);
        blockedHashes.put("tenant1:secret", entered);
        TestRequestChannel inFlightRequest = new TestRequestChannel("tenant1", "wrong");
        Thread inFlight = new Thread(() -> login(inFlightRequest));
        inFlight.start();
        threads.add(inFlight);
        assertTrue("check did not start", entered.await(10, TimeUnit.SECONDS));

        // ... while the cache of tenant1 is flushed ...
        registry.invalidateUserCache(new String[] { "tenant1" });

        // ... and then it fails.
        release.countDown();
        inFlight.join(10_000);
        assertEquals(401, inFlightRequest.status());

        // Its failure must not be remembered: the same wrong password is checked again.
        assertFalse(login(new TestRequestChannel("tenant1", "wrong")));
        assertEquals(2, checksOf("tenant1"));
    }

    // --- harness -------------------------------------------------------------------------------

    private static Settings limit(int limit) {
        return Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, limit).build();
    }

    private void addUser(String user, String password) {
        when(users.exists(user)).thenReturn(true);
        when(users.getHash(user)).thenReturn(user + ":" + password);
        when(users.getBackendRoles(user)).thenReturn(ImmutableSet.of());
        when(users.getSecurityRoles(user)).thenReturn(ImmutableSet.of());
        when(users.getAttributes(user)).thenReturn(ImmutableMap.of());
    }

    private int checksOf(String user) {
        return checks.entrySet().stream().filter(e -> e.getKey().startsWith(user + ":")).mapToInt(e -> e.getValue().get()).sum();
    }

    private int checksOfUnknownUsers() {
        return checks.entrySet().stream().filter(e -> !e.getKey().contains(":")).mapToInt(e -> e.getValue().get()).sum();
    }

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
        TreeSet<AuthDomain> domains = new TreeSet<>(List.of(new AuthDomain(backend, basicAuthenticator(), false, 0)));
        domains.addAll(List.of(laterDomains));
        r.onDynamicConfigModelChanged(
            dynamicConfig(domains, authorizers, ImmutableMultimap.of(backend.getClass().getName(), backendListener))
        );
    }

    /** The internal basic domain at order 0, then {@code second} with its own per-backend failure listener. */
    private void configureWithSecondDomain(AuthDomain second, AuthFailureListener secondListener) {
        TreeSet<AuthDomain> domains = new TreeSet<>(List.of(new AuthDomain(backend, basicAuthenticator(), false, 0), second));
        registry.onDynamicConfigModelChanged(
            dynamicConfig(
                domains,
                Collections.emptySet(),
                ImmutableMultimap.of(
                    backend.getClass().getName(),
                    backendListener,
                    second.getBackend().getClass().getName(),
                    secondListener
                )
            )
        );
    }

    /** A second password backend, for example LDAP, that accepts or refuses every user. */
    private static AuthenticationBackend secondBackend(boolean authenticates) {
        AuthenticationBackend second = mock(AuthenticationBackend.class);
        when(second.getType()).thenReturn("ldap");
        when(second.authenticate(any())).thenAnswer(invocation -> {
            if (!authenticates) {
                throw new OpenSearchSecurityException("invalid credentials");
            }
            AuthenticationContext context = invocation.getArgument(0);
            return new User(context.getCredentials().getUsername());
        });
        return second;
    }

    private DynamicConfigModel dynamicConfig(
        TreeSet<AuthDomain> domains,
        Set<AuthorizationBackend> authorizers,
        ImmutableMultimap<String, AuthFailureListener> backendListeners
    ) {
        DynamicConfigModel dcm = mock(DynamicConfigModel.class);
        when(dcm.isAnonymousAuthenticationEnabled()).thenReturn(false);
        when(dcm.getRestAuthDomains()).thenReturn(domains);
        when(dcm.getRestAuthorizers()).thenReturn(authorizers);
        when(dcm.getIpAuthFailureListeners()).thenReturn(List.of(ipRateLimiter));
        when(dcm.getAuthBackendFailureListeners()).thenReturn(backendListeners);
        when(dcm.getIpClientBlockRegistries()).thenReturn(List.of(ipRateLimiter));
        when(dcm.getAuthBackendClientBlockRegistries()).thenReturn(ImmutableMultimap.of());
        when(dcm.getHostsResolverMode()).thenReturn("ip-only");
        return dcm;
    }

    private static HTTPAuthenticator basicAuthenticator() {
        HTTPAuthenticator authenticator = mock(HTTPAuthenticator.class);
        when(authenticator.getType()).thenReturn("basic");
        when(authenticator.extractCredentials(any(), any())).thenAnswer(invocation -> {
            TestRequestChannel request = invocation.getArgument(0);
            return new AuthCredentials(request.user, request.password.getBytes(StandardCharsets.UTF_8)).markComplete();
        });
        return authenticator;
    }

    /** Starts a login of {@code user} on another thread and waits until its password check holds a permit. */
    private void holdPermit(String user) throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        blockedHashes.put(user + ":secret", entered);
        Thread t = new Thread(() -> login(new TestRequestChannel(user, "secret")));
        t.start();
        threads.add(t);
        assertTrue(user + " login did not reach the password check", entered.await(10, TimeUnit.SECONDS));
    }

    /** One login in a fresh thread context, as each REST request gets. */
    private boolean login(TestRequestChannel request) {
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            return registry.authenticate(request);
        }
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
