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
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.AuthBackendThrottledException;
import org.opensearch.security.auth.InvalidCredentialsException;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * The throttle on its own: the switch, the limit on concurrent checks, the incorrect-credential cache and their
 * dynamic settings.
 */
public class PasswordVerificationThrottleTest {

    private static final Settings THROTTLING_ON = Settings.builder()
        .put(ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED, true)
        .build();

    private final CountDownLatch release = new CountDownLatch(1);
    private final List<Thread> holders = new ArrayList<>();
    private PasswordVerificationThrottle throttle;
    private ClusterSettings clusterSettings;

    @Before
    public void setUp() {
        throttle = newThrottle(THROTTLING_ON);
    }

    @After
    public void tearDown() throws Exception {
        release.countDown();
        for (Thread holder : holders) {
            holder.join(10_000);
        }
    }

    private PasswordVerificationThrottle newThrottle(Settings settings) {
        PasswordVerificationThrottle t = new PasswordVerificationThrottle(settings);
        clusterSettings = new ClusterSettings(
            settings,
            Set.of(
                SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING,
                SecuritySettings.MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING,
                SecuritySettings.INCORRECT_CREDENTIAL_CACHE_TTL_SETTING,
                SecuritySettings.INCORRECT_CREDENTIAL_CACHE_MAX_SIZE_SETTING
            )
        );
        t.registerClusterSettingsChangeListener(clusterSettings);
        return t;
    }

    // --- settings ------------------------------------------------------------------------------

    @Test
    public void defaultLimitIsHalfTheProcessorsAndAtLeastTwo() {
        int expected = Math.max(2, Runtime.getRuntime().availableProcessors() / 2);
        assertEquals(expected, PasswordVerificationThrottle.defaultMaxConcurrentPasswordVerifications());
        assertEquals(expected, throttle.getMaxConcurrentPasswordVerifications());
    }

    @Test
    public void nodeSettingIsApplied() {
        PasswordVerificationThrottle t = newThrottle(
            Settings.builder().put(THROTTLING_ON).put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, 3).build()
        );
        assertEquals(3, t.getMaxConcurrentPasswordVerifications());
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
        clusterSettings.applySettings(limit(1));
        assertEquals(1, throttle.getMaxConcurrentPasswordVerifications());
        clusterSettings.applySettings(limit(0));
        assertEquals(0, throttle.getMaxConcurrentPasswordVerifications());
        clusterSettings.applySettings(Settings.EMPTY);
        assertEquals(
            PasswordVerificationThrottle.defaultMaxConcurrentPasswordVerifications(),
            throttle.getMaxConcurrentPasswordVerifications()
        );
    }

    // --- switch --------------------------------------------------------------------------------

    @Test
    public void throttlingIsOffByDefault() throws Exception {
        assertFalse(SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING.get(Settings.EMPTY));
        assertFalse(ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED_DEFAULT);
        throttle = newThrottle(limit(1));
        assertFalse(throttle.isEnabled());

        holdPermit("holder");
        assertEquals("other", throttle.verify(credentials("other", "secret"), () -> new User("other")).getName());

        AtomicInteger runs = new AtomicInteger();
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertEquals("a failed check is not remembered while throttling is off", 2, runs.get());
    }

    @Test
    public void throttlingCanBeToggledLive() throws Exception {
        throttle = newThrottle(limit(1));
        clusterSettings.applySettings(Settings.builder().put(THROTTLING_ON).put(limit(1)).build());
        assertTrue(throttle.isEnabled());
        holdPermit("holder");
        assertThrows(AuthBackendThrottledException.class, () -> throttle.verify(credentials("other", "secret"), () -> new User("other")));

        clusterSettings.applySettings(limit(1));
        assertFalse(throttle.isEnabled());
        assertEquals("other", throttle.verify(credentials("other", "secret"), () -> new User("other")).getName());
    }

    // --- limit ---------------------------------------------------------------------------------

    @Test
    public void checkOverTheLimitIsRejectedWithoutRunning() throws Exception {
        clusterSettings.applySettings(limit(1));
        holdPermit("holder");

        AtomicInteger runs = new AtomicInteger();
        AuthBackendThrottledException e = assertThrows(
            AuthBackendThrottledException.class,
            () -> throttle.verify(credentials("other", "secret"), () -> {
                runs.incrementAndGet();
                return new User("other");
            })
        );
        assertEquals(0, runs.get());
        assertEquals("Concurrent password verification limit reached, limit 1", e.getMessage());
    }

    @Test
    public void raisedLimitIsAppliedToNewChecks() throws Exception {
        clusterSettings.applySettings(limit(1));
        clusterSettings.applySettings(limit(2));

        // Both checks run at once only if the limit is 2, not 1; the third is over the limit of 2.
        holdPermit("first");
        holdPermit("second");
        assertThrows(AuthBackendThrottledException.class, () -> throttle.verify(credentials("third", "secret"), () -> new User("third")));
    }

    @Test
    public void disabledLimitDoesNotThrottle() throws Exception {
        clusterSettings.applySettings(limit(0));
        holdPermit("holder");
        assertEquals("other", throttle.verify(credentials("other", "secret"), () -> new User("other")).getName());
    }

    @Test
    public void permitIsReleasedWhateverTheOutcome() {
        clusterSettings.applySettings(limit(1));
        throttle.verify(credentials("tenant1", "secret"), () -> new User("tenant1"));
        assertThrows(
            InvalidCredentialsException.class,
            () -> throttle.verify(credentials("tenant1", "wrong"), failing(new AtomicInteger()))
        );
        assertThrows(OpenSearchSecurityException.class, () -> throttle.verify(credentials("tenant1", "other"), () -> {
            throw new OpenSearchSecurityException("not configured");
        }));
        assertEquals("tenant2", throttle.verify(credentials("tenant2", "secret"), () -> new User("tenant2")).getName());
    }

    // --- incorrect-credential cache ------------------------------------------------------------

    @Test
    public void failedCheckIsRememberedAndNotRunAgain() {
        AtomicInteger runs = new AtomicInteger();
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertEquals(1, runs.get());

        // the key is the user and the password
        AtomicInteger otherRuns = new AtomicInteger();
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong2"), failing(otherRuns)));
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant2", "wrong"), failing(otherRuns)));
        assertEquals(2, otherRuns.get());
    }

    @Test
    public void onlyDefinitiveFailuresAreRemembered() {
        AtomicInteger runs = new AtomicInteger();
        for (int i = 0; i < 2; i++) {
            assertThrows(OpenSearchSecurityException.class, () -> throttle.verify(credentials("tenant1", "secret"), () -> {
                runs.incrementAndGet();
                throw new OpenSearchSecurityException("Internal authentication backend not configured");
            }));
        }
        assertEquals(2, runs.get());
    }

    @Test
    public void incorrectCredentialCacheCanBeDisabledLive() {
        AtomicInteger runs = new AtomicInteger();
        clusterSettings.applySettings(Settings.builder().put(ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_TTL_MINUTES, 0).build());
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertEquals(2, runs.get());

        clusterSettings.applySettings(Settings.builder().put(ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_MAX_SIZE, 0).build());
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertEquals(4, runs.get());
    }

    @Test
    public void invalidateAllForgetsFailedChecks() {
        AtomicInteger runs = new AtomicInteger();
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        throttle.invalidateAll();
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertEquals(2, runs.get());
    }

    @Test
    public void invalidateUsersForgetsOnlyTheirFailedChecks() {
        AtomicInteger runs = new AtomicInteger();
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant2", "wrong"), failing(runs)));

        throttle.invalidateUsers(List.of("tenant1"));

        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant1", "wrong"), failing(runs)));
        assertThrows(InvalidCredentialsException.class, () -> throttle.verify(credentials("tenant2", "wrong"), failing(runs)));
        assertEquals("only the failed check of tenant1 runs again", 3, runs.get());
    }

    @Test
    public void invalidateUsersWhileThrottlingIsOffDoesNothing() {
        throttle = newThrottle(Settings.EMPTY);
        throttle.invalidateUsers(List.of("tenant1"));
        assertEquals("tenant1", throttle.verify(credentials("tenant1", "secret"), () -> new User("tenant1")).getName());
    }

    @Test
    public void failedCheckRunningAcrossInvalidateAllIsNotRemembered() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        Thread inFlight = new Thread(() -> assertThrows(InvalidCredentialsException.class, () -> {
            throttle.verify(credentials("tenant1", "changed"), () -> {
                entered.countDown();
                awaitRelease();
                throw new InvalidCredentialsException("password does not match");
            });
        }));
        inFlight.start();
        holders.add(inFlight);
        assertTrue("check did not start", entered.await(10, TimeUnit.SECONDS));

        throttle.invalidateAll();
        release.countDown();
        inFlight.join(10_000);

        AtomicInteger runs = new AtomicInteger();
        User user = throttle.verify(credentials("tenant1", "changed"), () -> {
            runs.incrementAndGet();
            return new User("tenant1");
        });
        assertEquals("tenant1", user.getName());
        assertEquals("the failure from before the invalidation is not remembered", 1, runs.get());
    }

    // --- harness -------------------------------------------------------------------------------

    private static Settings limit(int limit) {
        return Settings.builder().put(ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS, limit).build();
    }

    private static AuthCredentials credentials(String user, String password) {
        return new AuthCredentials(user, password.getBytes(StandardCharsets.UTF_8));
    }

    private static Supplier<User> failing(AtomicInteger runs) {
        return () -> {
            runs.incrementAndGet();
            throw new InvalidCredentialsException("password does not match");
        };
    }

    /** Starts a check of {@code user} on another thread and waits until it runs; it ends when {@link #release} is counted down. */
    private void holdPermit(String user) throws InterruptedException {
        CountDownLatch entered = new CountDownLatch(1);
        Thread t = new Thread(() -> throttle.verify(credentials(user, "secret"), () -> {
            entered.countDown();
            awaitRelease();
            return new User(user);
        }));
        t.start();
        holders.add(t);
        assertTrue(user + " check did not start", entered.await(10, TimeUnit.SECONDS));
    }

    private void awaitRelease() {
        try {
            assertTrue(release.await(10, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
