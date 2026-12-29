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

package org.opensearch.security.auth.internal;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.AuthBackendThrottledException;
import org.opensearch.security.auth.AuthenticationContext;
import org.opensearch.security.auth.InvalidCredentialsException;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.securityconf.InternalUsersModel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The internal backend runs its password checks through the throttle: unknown and known users are limited and
 * remembered alike, impersonation does not check a password, and a change of the internal users forgets the
 * remembered failed checks, including one that was still running, so a changed password works at once.
 */
public class InternalAuthenticationBackendThrottlingTest {

    private static final Settings THROTTLING_ON_LIMIT_1 = Settings.builder()
        .put(ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED, true)
        .put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 1)
        .build();

    private final PasswordHasher passwordHasher = mock(PasswordHasher.class);
    /** Number of password checks per stored hash; the dummy hash of unknown users counts as one key. */
    private final Map<String, AtomicInteger> checks = new ConcurrentHashMap<>();
    /** Checks against these stored hashes signal entry and wait for {@link #release}. */
    private final Map<String, CountDownLatch> blockedHashes = new ConcurrentHashMap<>();
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<Thread> threads = new ArrayList<>();

    private InternalAuthenticationBackend backend;

    @Before
    public void setUp() {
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
        backend = new InternalAuthenticationBackend(passwordHasher, new PasswordVerificationThrottle(THROTTLING_ON_LIMIT_1));
        backend.onInternalUsersModelChanged(users(Map.of("tenant1", "P1-secret", "tenant2", "P2-secret", "holder", "secret")));
    }

    @After
    public void tearDown() throws Exception {
        release.countDown();
        for (Thread t : threads) {
            t.join(10_000);
        }
    }

    @Test
    public void unknownAndKnownUsersAreThrottledAlike() throws Exception {
        holdPermit("holder", "secret");

        assertThrows(AuthBackendThrottledException.class, () -> login("ghost", "secret"));
        assertThrows(AuthBackendThrottledException.class, () -> login("tenant1", "wrong"));
        assertEquals("only the holder's check ran", Map.of("holder:secret", 1), counts());
    }

    @Test
    public void unknownAndKnownUsersAreRememberedAlike() {
        for (int i = 0; i < 2; i++) {
            assertThrows(InvalidCredentialsException.class, () -> login("ghost", "secret"));
            assertThrows(InvalidCredentialsException.class, () -> login("tenant1", "wrong"));
        }
        assertEquals(1, checksOfUnknownUsers());
        assertEquals(1, checksOf("tenant1"));
    }

    @Test
    public void internalUsersChangeClearsRememberedFailedChecks() {
        assertThrows(InvalidCredentialsException.class, () -> login("tenant1", "wrong"));
        assertThrows(InvalidCredentialsException.class, () -> login("tenant2", "wrong"));
        assertThrows(InvalidCredentialsException.class, () -> login("tenant1", "wrong"));
        assertEquals(1, checksOf("tenant1"));

        backend.onInternalUsersModelChanged(users(Map.of("tenant1", "P1-secret", "tenant2", "P2-secret")));

        assertThrows(InvalidCredentialsException.class, () -> login("tenant1", "wrong"));
        assertThrows(InvalidCredentialsException.class, () -> login("tenant2", "wrong"));
        assertEquals(2, checksOf("tenant1"));
        assertEquals(2, checksOf("tenant2"));
    }

    @Test
    public void changedPasswordIsAcceptedAtOnce() {
        assertThrows(InvalidCredentialsException.class, () -> login("tenant1", "P1-changed"));
        assertThrows(InvalidCredentialsException.class, () -> login("tenant1", "P1-changed"));
        assertEquals("the failed check is remembered", 1, checksOf("tenant1"));

        backend.onInternalUsersModelChanged(users(Map.of("tenant1", "P1-changed", "tenant2", "P2-secret")));

        assertEquals("tenant1", login("tenant1", "P1-changed").getName());
        assertThrows(InvalidCredentialsException.class, () -> login("tenant1", "P1-secret"));
    }

    @Test
    public void failedCheckRunningDuringAPasswordChangeIsNotRemembered() throws Exception {
        // A check of the password that is about to become correct has read the old model and its hash, and is blocked
        // inside the hash check ...
        CountDownLatch entered = new CountDownLatch(1);
        blockedHashes.put("tenant1:P1-secret", entered);
        AtomicReference<Throwable> outcome = new AtomicReference<>();
        Thread inFlight = new Thread(() -> {
            try {
                login("tenant1", "P1-changed");
            } catch (Throwable t) {
                outcome.set(t);
            }
        });
        inFlight.start();
        threads.add(inFlight);
        assertTrue("check did not start", entered.await(10, TimeUnit.SECONDS));

        // ... while the new model is swapped in, which also runs invalidateAll() ...
        backend.onInternalUsersModelChanged(users(Map.of("tenant1", "P1-changed", "tenant2", "P2-secret")));

        // ... and then it fails against the old hash and its failure is recorded.
        release.countDown();
        inFlight.join(10_000);
        assertTrue("the check in flight fails: " + outcome.get(), outcome.get() instanceof InvalidCredentialsException);

        // Its failure must not be remembered: the new password works at once and is checked against the new hash.
        assertEquals("tenant1", login("tenant1", "P1-changed").getName());
        assertEquals(1, checks.get("tenant1:P1-changed").get());
    }

    @Test
    public void impersonationIsNotThrottled() throws Exception {
        holdPermit("holder", "secret");
        assertTrue(backend.impersonate(new User("tenant1")).isPresent());
    }

    // --- harness -------------------------------------------------------------------------------

    private User login(String user, String password) {
        return backend.authenticate(
            new AuthenticationContext(new AuthCredentials(user, password.getBytes(StandardCharsets.UTF_8)).markComplete())
        );
    }

    /** Starts a login on another thread and waits until its password check runs; it ends when {@link #release} is counted down. */
    private void holdPermit(String user, String password) throws InterruptedException {
        CountDownLatch entered = new CountDownLatch(1);
        blockedHashes.put(user + ":" + password, entered);
        Thread t = new Thread(() -> login(user, password));
        t.start();
        threads.add(t);
        assertTrue(user + " check did not start", entered.await(10, TimeUnit.SECONDS));
    }

    private int checksOf(String user) {
        return checks.entrySet().stream().filter(e -> e.getKey().startsWith(user + ":")).mapToInt(e -> e.getValue().get()).sum();
    }

    private int checksOfUnknownUsers() {
        return checks.entrySet().stream().filter(e -> !e.getKey().contains(":")).mapToInt(e -> e.getValue().get()).sum();
    }

    private Map<String, Integer> counts() {
        Map<String, Integer> counts = new HashMap<>();
        checks.forEach((hash, count) -> counts.put(hash, count.get()));
        return counts;
    }

    private static InternalUsersModel users(Map<String, String> passwords) {
        InternalUsersModel model = mock(InternalUsersModel.class);
        passwords.forEach((user, password) -> {
            when(model.exists(user)).thenReturn(true);
            when(model.getHash(user)).thenReturn(user + ":" + password);
            when(model.getBackendRoles(user)).thenReturn(ImmutableSet.of());
            when(model.getSecurityRoles(user)).thenReturn(ImmutableSet.of());
            when(model.getAttributes(user)).thenReturn(ImmutableMap.of());
        });
        return model;
    }
}
