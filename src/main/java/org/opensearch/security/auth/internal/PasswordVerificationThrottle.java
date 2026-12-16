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

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.AuthBackendThrottledException;
import org.opensearch.security.auth.InvalidCredentialsException;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;

/**
 * Throttles the password checks of the {@link InternalAuthenticationBackend} on one node. One instance per node.
 *
 * <p>While {@link SecuritySettings#PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING} is true:
 * <ul>
 *   <li>at most {@link SecuritySettings#MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING} checks run at once; a check
 *       over the limit is rejected with {@link AuthBackendThrottledException};</li>
 *   <li>credentials that failed a check are remembered in the incorrect-credential cache and rejected again without
 *       running the check.</li>
 * </ul>
 * While it is false, checks run as they are. All four settings are dynamic.
 */
public class PasswordVerificationThrottle {

    private static final Logger log = LogManager.getLogger(PasswordVerificationThrottle.class);

    // Setting values; each is stored by its own settings consumer, which then recomputes the state.
    private volatile boolean enabled;
    private volatile int configuredLimit;
    private volatile int cacheTtlMinutes;
    private volatile int cacheMaxSize;

    // What checks use; replaced as a whole on every setting change. null while throttling is off.
    private volatile State state;

    // Incremented by invalidateAll() and invalidateUsers(), so that a failed check that ran across them is not remembered.
    private final AtomicLong generation = new AtomicLong();

    public PasswordVerificationThrottle(final Settings settings) {
        this.enabled = SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING.get(settings);
        this.configuredLimit = SecuritySettings.MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING.get(settings);
        this.cacheTtlMinutes = SecuritySettings.INCORRECT_CREDENTIAL_CACHE_TTL_SETTING.get(settings);
        this.cacheMaxSize = SecuritySettings.INCORRECT_CREDENTIAL_CACHE_MAX_SIZE_SETTING.get(settings);
        recompute();
    }

    public void registerClusterSettingsChangeListener(final ClusterSettings clusterSettings) {
        clusterSettings.addSettingsUpdateConsumer(SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING, value -> {
            enabled = value;
            recompute();
        });
        clusterSettings.addSettingsUpdateConsumer(SecuritySettings.MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING, value -> {
            configuredLimit = value;
            recompute();
        });
        clusterSettings.addSettingsUpdateConsumer(SecuritySettings.INCORRECT_CREDENTIAL_CACHE_TTL_SETTING, value -> {
            cacheTtlMinutes = value;
            recompute();
        });
        clusterSettings.addSettingsUpdateConsumer(SecuritySettings.INCORRECT_CREDENTIAL_CACHE_MAX_SIZE_SETTING, value -> {
            cacheMaxSize = value;
            recompute();
        });
    }

    private synchronized void recompute() {
        if (!enabled) {
            state = null;
            log.info("Password verification throttling disabled");
            return;
        }
        final int limit = getMaxConcurrentPasswordVerifications();
        // A check in flight releases the semaphore it acquired, so replacing the semaphore leaks no permit.
        final Semaphore permits = limit > ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS_DISABLED
            ? new Semaphore(limit)
            : null;
        // A TTL or size of 0 makes Guava keep no entry, which turns the cache off.
        final Cache<AuthCredentials, Boolean> incorrectCredentialCache = CacheBuilder.newBuilder()
            .expireAfterWrite(cacheTtlMinutes, TimeUnit.MINUTES)
            .maximumSize(cacheMaxSize)
            .build();
        state = new State(permits, limit, incorrectCredentialCache);
        log.info(
            "Password verification throttling enabled: concurrent password verification limit {}, "
                + "incorrect-credential cache ttl {} minutes, max size {}",
            permits != null ? limit : "disabled",
            cacheTtlMinutes,
            cacheMaxSize
        );
    }

    static int defaultMaxConcurrentPasswordVerifications() {
        return Math.max(2, Runtime.getRuntime().availableProcessors() / 2);
    }

    boolean isEnabled() {
        return enabled;
    }

    int getMaxConcurrentPasswordVerifications() {
        final int configured = configuredLimit;
        return configured == ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS_AUTO
            ? defaultMaxConcurrentPasswordVerifications()
            : configured;
    }

    /**
     * Runs a password check under the throttle. While throttling is off, the check just runs.
     *
     * @param credentials the credentials being checked; also the key of the incorrect-credential cache
     * @param passwordCheck the check; throws {@link InvalidCredentialsException} for wrong credentials
     * @return the result of the check
     * @throws InvalidCredentialsException if the check fails, or if these credentials failed a recent check
     * @throws AuthBackendThrottledException if the concurrent password verification limit is reached
     */
    public User verify(final AuthCredentials credentials, final Supplier<User> passwordCheck) {
        final State current = state;
        if (current == null) {
            return passwordCheck.get();
        }

        if (current.incorrectCredentialCache.getIfPresent(credentials) != null) {
            if (log.isDebugEnabled()) {
                log.debug("Credentials for user {} found in incorrect-credential cache, rejecting", credentials.getUsername());
            }
            throw new InvalidCredentialsException("credentials failed a recent check");
        }

        final Semaphore permits = current.permits;
        if (permits != null && !permits.tryAcquire()) {
            log.debug("Concurrent password verification limit reached, rejecting auth for user {}", credentials.getUsername());
            throw new AuthBackendThrottledException("Concurrent password verification limit reached, limit " + current.limit);
        }
        try {
            // Read before the check reads the internal users: a check that still reads the old users has then read
            // the generation from before the change (see the catch block).
            final long generationAtStart = generation.get();
            try {
                return passwordCheck.get();
            } catch (InvalidCredentialsException e) {
                // Definitive credential failure (wrong user / wrong password / empty password).
                // Transient errors (e.g. "not configured" during startup/reload)
                // throw plain OpenSearchSecurityException and are NOT cached.
                current.incorrectCredentialCache.put(credentials, Boolean.TRUE);
                // A check that read the old internal users can fail although the new password is this one.
                // invalidateAll() and invalidateUsers() increment the generation and then remove the entries, and this
                // put comes before the second read of the generation. So either that read sees the change and drops the
                // entry here, or the removal comes after the put and drops it: no stale entry is left in either order.
                if (generation.get() != generationAtStart) {
                    current.incorrectCredentialCache.invalidate(credentials);
                }
                throw e;
            }
        } finally {
            if (permits != null) {
                permits.release();
            }
        }
    }

    /**
     * Forgets all remembered failed checks. Called when the internal users change, which is how a new password
     * takes effect.
     */
    public void invalidateAll() {
        // Increment first, then clear: see verify().
        generation.incrementAndGet();
        final State current = state;
        if (current != null) {
            current.incorrectCredentialCache.invalidateAll();
        }
    }

    /**
     * Forgets the remembered failed checks of the given users. Called when the cache of these users is flushed, so a
     * cluster admin can always lift the throttling of one user.
     *
     * @param usernames the users whose failed checks are forgotten
     */
    public void invalidateUsers(final Collection<String> usernames) {
        // Increment first, then remove: see verify(). The generation is shared by all users, so a failed check of
        // another user that is running now is not remembered either; that only costs it one more check.
        generation.incrementAndGet();
        final State current = state;
        if (current != null) {
            final Set<String> names = new HashSet<>(usernames);
            current.incorrectCredentialCache.asMap().keySet().removeIf(credentials -> names.contains(credentials.getUsername()));
        }
    }

    private static final class State {
        private final Semaphore permits; // null when there is no limit
        private final int limit;
        private final Cache<AuthCredentials, Boolean> incorrectCredentialCache;

        private State(final Semaphore permits, final int limit, final Cache<AuthCredentials, Boolean> incorrectCredentialCache) {
            this.permits = permits;
            this.limit = limit;
            this.incorrectCredentialCache = incorrectCredentialCache;
        }
    }
}
