/*
 * Copyright 2015-2018 _floragunn_ GmbH
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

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
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import com.google.common.base.Strings;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.google.common.cache.RemovalListener;
import com.google.common.cache.RemovalNotification;
import com.google.common.collect.ImmutableSet;
import com.google.common.collect.Multimap;
import com.google.common.util.concurrent.UncheckedExecutionException;
import org.apache.http.HttpHeaders;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.blocking.ClientBlockRegistry;
import org.opensearch.security.auth.internal.NoOpAuthenticationBackend;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.filter.GrpcRequestChannel;
import org.opensearch.security.filter.SecurityRequest;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.securityconf.DynamicConfigModel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.HostAndCidrMatcher;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import org.greenrobot.eventbus.Subscribe;

import static org.apache.http.HttpStatus.SC_BAD_REQUEST;
import static org.apache.http.HttpStatus.SC_FORBIDDEN;
import static org.apache.http.HttpStatus.SC_SERVICE_UNAVAILABLE;
import static org.apache.http.HttpStatus.SC_TOO_MANY_REQUESTS;
import static org.apache.http.HttpStatus.SC_UNAUTHORIZED;
import static org.opensearch.security.auth.http.saml.HTTPSamlAuthenticator.SAML_TYPE;
import static org.opensearch.security.http.HTTPBasicAuthenticator.BASIC_TYPE;

public class BackendRegistry {

    protected static final Logger log = LogManager.getLogger(BackendRegistry.class);
    private static final Set<String> GRPC_SUPPORTED_AUTH = Set.of("jwt", "basic", "proxy");
    private static final long THROTTLE_LOG_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(10);

    private SortedSet<AuthDomain> restAuthDomains;
    private Set<AuthorizationBackend> restAuthorizers;

    private List<AuthFailureListener> ipAuthFailureListeners;
    private Multimap<String, AuthFailureListener> authBackendFailureListeners;
    private List<ClientBlockRegistry<InetAddress>> ipClientBlockRegistries;
    private Multimap<String, ClientBlockRegistry<String>> authBackendClientBlockRegistries;
    private String hostResolverMode;

    private volatile boolean initialized;
    private volatile boolean injectedUserEnabled = false;
    private final AdminDNs adminDns;
    private final XFFResolver xffResolver;
    private volatile boolean anonymousAuthEnabled = false;
    private final Settings opensearchSettings;
    private final AuditLog auditLog;
    private final ThreadPool threadPool;
    private final UserInjector userInjector;
    private final ClusterInfoHolder clusterInfoHolder;
    private final PasswordVerificationThrottle passwordVerificationThrottle;
    private int ttlInMin;
    private Cache<AuthCredentials, User> userCache; // rest standard
    private final AtomicLong throttledSinceLastLog = new AtomicLong();
    private final AtomicLong nextThrottleLogNanos = new AtomicLong(System.nanoTime());
    private Cache<String, User> restImpersonationCache; // used for rest impersonation
    private Cache<RoleCacheKey, Set<String>> restRoleCache; //

    /**
     * Key of {@link #restRoleCache}: the auth domain that authenticated the user, the user name, and the backend roles the
     * user had before the authorizers ran. Authenticators such as JWT, OIDC and proxy authentication take backend roles
     * from the request, so they can differ between requests of the same user. The authorizers can also resolve different
     * roles for the same name in different auth domains: LDAP authorization searches by the DN an LDAP authentication
     * backend found, and its skip_users setting can skip a user that another domain authenticated. Roles resolved for one
     * request must not be reused for another. Auth domains compare by identity; all caches are invalidated when the
     * security configuration, and with it the auth domains, change.
     */
    private record RoleCacheKey(AuthDomain authDomain, String username, ImmutableSet<String> backendRoles) {
    }

    private void createCaches() {
        userCache = CacheBuilder.newBuilder()
            .expireAfterWrite(ttlInMin, TimeUnit.MINUTES)
            .removalListener(new RemovalListener<AuthCredentials, User>() {
                @Override
                public void onRemoval(RemovalNotification<AuthCredentials, User> notification) {
                    log.debug("Clear user cache for {} due to {}", notification.getKey().getUsername(), notification.getCause());
                }
            })
            .build();

        restImpersonationCache = CacheBuilder.newBuilder()
            .expireAfterWrite(ttlInMin, TimeUnit.MINUTES)
            .removalListener(new RemovalListener<String, User>() {
                @Override
                public void onRemoval(RemovalNotification<String, User> notification) {
                    log.debug("Clear user cache for {} due to {}", notification.getKey(), notification.getCause());
                }
            })
            .build();

        restRoleCache = CacheBuilder.newBuilder()
            .expireAfterWrite(ttlInMin, TimeUnit.MINUTES)
            .removalListener(new RemovalListener<RoleCacheKey, Set<String>>() {
                @Override
                public void onRemoval(RemovalNotification<RoleCacheKey, Set<String>> notification) {
                    log.debug("Clear user cache for {} due to {}", notification.getKey().username(), notification.getCause());
                }
            })
            .build();
    }

    public void registerClusterSettingsChangeListener(final ClusterSettings clusterSettings) {
        clusterSettings.addSettingsUpdateConsumer(SecuritySettings.CACHE_TTL_SETTING, newTtlInMin -> {
            log.info("Detected change in settings, cluster setting for TTL is {}", newTtlInMin);

            ttlInMin = newTtlInMin;
            createCaches();
        });
    }

    private void logThrottled(final String username, final Object remoteAddress, final String reason) {
        throttledSinceLastLog.incrementAndGet();
        final long now = System.nanoTime();
        final long next = nextThrottleLogNanos.get();
        if (now - next >= 0 && nextThrottleLogNanos.compareAndSet(next, now + THROTTLE_LOG_INTERVAL_NANOS)) {
            log.warn(
                "Authentication throttled for {} from {} ({} throttled since last report): {}",
                username,
                remoteAddress,
                throttledSinceLastLog.getAndSet(0),
                reason
            );
        }
    }

    public BackendRegistry(
        final Settings settings,
        final AdminDNs adminDns,
        final XFFResolver xffResolver,
        final AuditLog auditLog,
        final ThreadPool threadPool,
        final ClusterInfoHolder clusterInfoHolder,
        final PasswordVerificationThrottle passwordVerificationThrottle
    ) {
        this.adminDns = adminDns;
        this.opensearchSettings = settings;
        this.xffResolver = xffResolver;
        this.auditLog = auditLog;
        this.threadPool = threadPool;
        this.clusterInfoHolder = clusterInfoHolder;
        this.passwordVerificationThrottle = Objects.requireNonNull(passwordVerificationThrottle);
        this.userInjector = new UserInjector(settings, threadPool, auditLog, xffResolver);
        this.restAuthDomains = Collections.emptySortedSet();
        this.ipAuthFailureListeners = Collections.emptyList();

        this.ttlInMin = settings.getAsInt(ConfigConstants.SECURITY_CACHE_TTL_MINUTES, 60);

        // This is going to be defined in the opensearch.yml, so it's best suited to be initialized once.
        this.injectedUserEnabled = opensearchSettings.getAsBoolean(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, false);
        initialized = this.injectedUserEnabled;

        createCaches();
    }

    public boolean isInitialized() {
        return initialized;
    }

    public int getTtlInMin() {
        return ttlInMin;
    }

    public void invalidateCache() {
        userCache.invalidateAll();
        restImpersonationCache.invalidateAll();
        restRoleCache.invalidateAll();
    }

    public void invalidateUserCache(String[] usernames) {
        if (usernames == null || usernames.length == 0) {
            log.warn("No usernames given, not invalidating user cache.");
            return;
        }

        Set<String> usernamesAsSet = new HashSet<>(Arrays.asList(usernames));

        // Invalidate entries in the userCache by iterating over the keys and matching the username.
        userCache.asMap()
            .keySet()
            .stream()
            .filter(authCreds -> usernamesAsSet.contains(authCreds.getUsername()))
            .forEach(userCache::invalidate);

        // Invalidate entries in the restImpersonationCache directly since it uses the username as the key.
        restImpersonationCache.invalidateAll(usernamesAsSet);

        // Invalidate entries in the restRoleCache by iterating over the keys and matching the username.
        restRoleCache.asMap().keySet().stream().filter(key -> usernamesAsSet.contains(key.username())).forEach(restRoleCache::invalidate);

        // Forget their failed password checks too, so flushing a user also lifts the throttling of that user.
        passwordVerificationThrottle.invalidateUsers(usernamesAsSet);

        // If the user isn't found it still says this, which could be bad
        log.debug("Cache invalidated for all valid users from list: {}", String.join(", ", usernamesAsSet));
    }

    @Subscribe
    public void onDynamicConfigModelChanged(DynamicConfigModel dcm) {

        invalidateCache();
        anonymousAuthEnabled = dcm.isAnonymousAuthenticationEnabled()// config.dynamic.http.anonymous_auth_enabled
            && !opensearchSettings.getAsBoolean(ConfigConstants.SECURITY_COMPLIANCE_DISABLE_ANONYMOUS_AUTHENTICATION, false);

        restAuthDomains = Collections.unmodifiableSortedSet(dcm.getRestAuthDomains());
        restAuthorizers = Collections.unmodifiableSet(dcm.getRestAuthorizers());

        ipAuthFailureListeners = dcm.getIpAuthFailureListeners();
        authBackendFailureListeners = dcm.getAuthBackendFailureListeners();
        ipClientBlockRegistries = dcm.getIpClientBlockRegistries();
        authBackendClientBlockRegistries = dcm.getAuthBackendClientBlockRegistries();
        hostResolverMode = dcm.getHostsResolverMode();

        // OpenSearch Security no default authc
        initialized = !restAuthDomains.isEmpty() || anonymousAuthEnabled || injectedUserEnabled;
    }

    /**
     * Checks if the request uses a SuperAdmin certificate. The certificate DN is read from the thread context.
     */
    public boolean hasSuperAdminCertificate() {
        final String sslPrincipal = (String) this.threadPool.getThreadContext()
            .getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_PRINCIPAL);
        return adminDns.isAdminDN(sslPrincipal);
    }

    /**
     * Iterates through configured auth domains, extracting credentials from the request and thread context.
     * Credentials are authenticated with the auth backend. Resulting user and roles are stashed in the thread context.
     * @param request specifying HTTP headers, client ip, and channel to send error response.
     * @return true if any user is authenticated for this request.
     */
    public boolean authenticate(final SecurityRequestChannel request) {
        /*
        Over gRPC, we do not support the full set of authentication features.
        - Auth domain support is limited to JWT, Basic and Proxy only.
        - Authenticating as superuser is blocked over gRPC.
        - Tenant headers are unsupported.
        - Anonymous auth is unsupported.
         */
        boolean gRPC = request instanceof GrpcRequestChannel;
        final boolean isDebugEnabled = log.isDebugEnabled();

        if (checkRemoteAddrBlocked(request)) {
            return false;
        }

        /*
        Authenticates superuser based on client certificate auth. The certificate DN is read from thread context and
        compared against adminDNs. If superuser is authenticated here we skip the remaining authentication flow.
        Note that non superuser client/cert authentication is handled separately by the HTTPClientCertAuthenticator
        auth backend.
         */
        ThreadContext threadContext = this.threadPool.getThreadContext();
        if (hasSuperAdminCertificate()) {
            // PKI authenticated REST call
            final String sslPrincipal = (String) threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_PRINCIPAL);
            User superuser = new User(sslPrincipal);
            threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, superuser);
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, superuser);
            return true;
        }

        /*
        Authenticate users injected in the thread context by internal components (plugins).
         */
        if (userInjector.injectUser(request)) {
            // ThreadContext injected user
            return true;
        }

        if (!checkInitialized(request)) {
            return false;
        }

        final TransportAddress remoteAddress = resolveRemoteAddress(request);

        /*
        Core authentication loop with user configured auth domains.
         */
        boolean authenticated = false;
        User authenticatedUser = null;
        AuthCredentials authCredentials = null;
        HTTPAuthenticator firstChallengingHttpAuthenticator = null;

        /*
        Set when a backend cannot run its check now (AuthBackendThrottledException), for example because the limit on
        concurrent password verifications is reached. That is not an authentication failure: the throttled domain notifies
        no failure listener, and the later auth domains are still tried and may authenticate the request.
        Only the throttled domain is left out. Another domain that runs its check and fails notifies its own per-backend
        failure listeners, and the request is then a failed login: failed-login audit and IP failure listeners, as without
        the throttle. If no domain authenticates the request, the answer is a 429, because the throttled check never decided:
        no challenge, in the loop or after it. If no other domain ran a check, nothing is counted.
         */
        boolean throttled = false;
        String throttledUsername = null;
        String throttledReason = null;
        boolean checkFailed = false;

        /*
        Iterate through configured auth domains.
         */
        for (final AuthDomain authDomain : restAuthDomains) {
            if (isDebugEnabled) {
                log.debug(
                    "Check authdomain for rest {}/{} or {} in total",
                    authDomain.getBackend().getType(),
                    authDomain.getOrder(),
                    restAuthDomains.size()
                );
            }

            final HTTPAuthenticator httpAuthenticator = authDomain.getHttpAuthenticator();

            /*
            Exclude unsupported auth domains over gRPC.
             */
            if (gRPC && !GRPC_SUPPORTED_AUTH.contains(httpAuthenticator.getType())) {
                if (isDebugEnabled) {
                    log.debug("Skipping un-supported auth domain {} for gRPC request", httpAuthenticator.getType());
                }
                continue;
            }

            /*
            If auth domain presents a challenge to client save this initial authenticator.
            The purpose is to re-request authentication in the case authentication fails on the initial challenge.
             */
            if (authDomain.isChallenge() && firstChallengingHttpAuthenticator == null) {
                firstChallengingHttpAuthenticator = httpAuthenticator;
            }

            /*
            Extract credentials for this auth domain from the request.
             */
            if (log.isTraceEnabled()) {
                log.trace("Try to extract auth creds from {} http authenticator", httpAuthenticator.getType());
            }
            final AuthCredentials ac;
            try {
                ac = httpAuthenticator.extractCredentials(request, threadPool.getThreadContext());
            } catch (Exception e1) {
                if (isDebugEnabled) {
                    log.debug("'{}' extracting credentials from {} http authenticator", e1.toString(), httpAuthenticator.getType(), e1);
                }
                continue;
            }

            /*
            The authenticator found a credential but refused it before authentication, for example a JWT subject with a
            reserved prefix. An explicit rejection fails the request: later auth domains and anonymous login are not tried.
            The rejected credential is never kept as authCredentials, so it cannot become the effective user.
            This holds even when an earlier domain was throttled: the rejection does not depend on that domain's check, and
            the request would be rejected the same way had that check run and failed.
             */
            if (ac != null && ac.isRejected()) {
                final Optional<SecurityResponse> challengeResponse = firstChallengingHttpAuthenticator == null
                    ? Optional.empty()
                    : firstChallengingHttpAuthenticator.reRequestAuthentication(request, null);
                auditLog.logFailedLogin(
                    authCredentials == null ? "<NONE>" : authCredentials.getUsername(),
                    false,
                    null,
                    request,
                    ac.getAttemptedPrincipal(),
                    ac.getFailureReason().name()
                );
                notifyIpAuthFailureListeners(request, authCredentials);
                request.queueForSending(
                    challengeResponse.orElseGet(() -> new SecurityResponse(SC_UNAUTHORIZED, "Authentication finally failed"))
                );
                return false;
            }

            /*
            User may be blocked from authenticating with this auth backend based on rate limiting configurations.
            Skip this auth domain if the user is blocked.
             */
            if (ac != null && isBlocked(authDomain.getBackend().getClass().getName(), ac.getUsername())) {
                if (isDebugEnabled) {
                    log.debug(
                        "Rejecting request because of blocked user: {}, authDomain: {}, channel: {}",
                        ac.getUsername(),
                        authDomain,
                        request.getClass().getName()
                    );
                }
                continue;
            }

            /*
            If not credentials are extracted by the auth domain we must handle remaining possible cases:
            1. Anonymous auth enabled and request is for anonymous login -> skip auth domain.
            Anonymous users are handled later outside of auth domain loop if no other user is authenticated.
            2. If auth domain is challenging and no credentials are found -> present challenge.
            SAML and basic auth for example redirect/re-request credentials from clients.

            Retain credentials extracted by an earlier auth domain. In a SAML and Basic chain, Basic can reject the
            credentials before HTTPSamlAuthenticator.extractCredentials() returns null because the request contains Basic
            credentials. SAML still requires challenge: true in the current reRequestAuthentication flow so it can issue its
            redirect; retaining the rejected credentials lets that challenge path audit the actual username.
             */
            if (ac != null) {
                authCredentials = ac;
            }
            if (ac == null) {
                // no credentials found in request
                if (!gRPC && anonymousAuthEnabled && isRequestForAnonymousLogin(request.params(), request.getHeaders())) {
                    continue;
                }

                if (authDomain.isChallenge()) {
                    if (throttled) {
                        // A throttled request is not challenged: it is answered 429 unless a later domain authenticates it.
                        continue;
                    }
                    final Optional<SecurityResponse> restResponse = httpAuthenticator.reRequestAuthentication(request, null);
                    if (restResponse.isPresent()) {
                        final String authenticatorType = authDomain.getHttpAuthenticator().getType();
                        // saml will always hit this to re-request authentication
                        if (!authenticatorType.equals(SAML_TYPE) || authCredentials != null) {
                            auditLog.logFailedLogin(
                                authCredentials == null ? "<NONE>" : authCredentials.getUsername(),
                                false,
                                null,
                                request
                            );
                        }
                        if (authenticatorType.equals(BASIC_TYPE)) {
                            log.warn("No 'Authorization' header, send 401 and 'WWW-Authenticate Basic'");
                        }
                        notifyIpAuthFailureListeners(request, authCredentials);
                        request.queueForSending(restResponse.get());
                        return false;
                    }
                } else {
                    // no reRequest possible
                    if (log.isTraceEnabled()) {
                        log.trace("No 'Authorization' header, send 403");
                    }
                    continue;
                }
            } else {
                org.apache.logging.log4j.ThreadContext.put("user", ac.getUsername());
                if (!ac.isComplete()) {
                    if (throttled) {
                        // As above: no challenge for a throttled request.
                        continue;
                    }
                    // credentials found in request but we need another client challenge
                    final Optional<SecurityResponse> restResponse = httpAuthenticator.reRequestAuthentication(request, ac);
                    if (restResponse.isPresent()) {
                        notifyIpAuthFailureListeners(request, ac);
                        request.queueForSending(restResponse.get());
                        return false;
                    } else {
                        // no reRequest possible
                        continue;
                    }

                }
            }

            /*
            Validates extracted credentials against an authentication backend.
            Populates associated roles for the authenticated user.
             */
            try {
                authenticatedUser = authcz(userCache, restRoleCache, ac, authDomain, restAuthorizers);
            } catch (AuthBackendThrottledException e) {
                if (isDebugEnabled) {
                    log.debug(
                        "Authentication throttled for user {} on backend {}: {}",
                        ac != null ? ac.getUsername() : null,
                        authDomain.getBackend().getType(),
                        e.getMessage()
                    );
                }
                // Not a failure: this domain notifies no failure listener, so its capacity rejection counts against neither
                // the client address nor the user. Try the later domains.
                if (!throttled) {
                    throttled = true;
                    throttledUsername = ac != null ? ac.getUsername() : null;
                    throttledReason = e.getMessage();
                }
                continue;
            }

            /*
            In the case where credentials are not validated by the auth backend notify its failure listeners and continue.
            This holds for a throttled request too: this domain ran its check and failed, so the request is a failed login
            even if it is answered 429 (see above).
             */
            if (authenticatedUser == null) {
                checkFailed = true;
                if (isDebugEnabled) {
                    log.debug(
                        "Cannot authenticate user {} (or add roles) with authdomain {}/{} of {}, try next",
                        ac.getUsername(),
                        authDomain.getBackend().getType(),
                        authDomain.getOrder(),
                        restAuthDomains
                    );
                }
                for (AuthFailureListener authFailureListener : this.authBackendFailureListeners.get(
                    authDomain.getBackend().getClass().getName()
                )) {
                    authFailureListener.onAuthFailure(
                        request.getRemoteAddress().map(InetSocketAddress::getAddress).orElse(null),
                        ac,
                        request
                    );
                }
                continue;
            }

            /*
            Disallow superuser authentication through auth domain.
            Only client cert authentication is allowed for this user.
             */
            authenticatedUser.setAuthenticatedBy(authDomain.getHttpAuthenticator().getType());

            if (adminDns.isAdmin(authenticatedUser)) {
                log.error("Cannot authenticate user because admin user is not permitted to login via HTTP");
                auditLog.logFailedLogin(authenticatedUser.getName(), true, null, request);
                request.queueForSending(
                    new SecurityResponse(SC_FORBIDDEN, "Cannot authenticate user because admin user is not permitted to login via HTTP")
                );
                return false;
            }

            /*
            Extract tenant context from the request for authenticated user.
            Will be used in conjunction with user to evaluate permissions in authorization steps.
             */
            final String tenant = resolveTenantFrom(request);

            if (isDebugEnabled) {
                log.debug("Rest user '{}' is authenticated", authenticatedUser);
                log.debug("securitytenant '{}'", tenant);
            }

            if (tenant != null) {
                if (gRPC) {
                    log.warn("gRPC request rejected: tenant selection not supported");
                    request.queueForSending(new SecurityResponse(SC_BAD_REQUEST, "Tenant selection not supported in gRPC"));
                    return false;
                }
                authenticatedUser = authenticatedUser.withRequestedTenant(tenant);
            }

            authenticated = true;
            break;
        }// end looping auth domains

        /*
        If authenticated stash the authenticated user in the thread context, handling user impersonation if provided.
         */
        if (authenticated) {
            final User impersonatedUser = impersonate(request, authenticatedUser);
            final User effectiveUser = impersonatedUser == null ? authenticatedUser : impersonatedUser;
            threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, effectiveUser);
            threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_INITIATING_USER, authenticatedUser.getName());

            threadPool.getThreadContext().putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, effectiveUser);
        } else {
            if (isDebugEnabled) {
                log.debug("User still not authenticated after checking {} auth domains", restAuthDomains.size());
            }

            /*
            A backend could not run its check now and no later domain authenticated the request. Answer 429 with Retry-After:
            the check did not run and the request is safe to retry. There is no final challenge, because the throttled check
            never decided. If another domain ran its check and failed, the request is a failed login all the same: it is
            audited and counted against the client address, as without the throttle.
             */
            if (throttled) {
                if (checkFailed) {
                    auditLog.logFailedLogin(authCredentials == null ? null : authCredentials.getUsername(), false, null, request);
                    notifyIpAuthFailureListeners(request, authCredentials);
                }
                logThrottled(throttledUsername, remoteAddress, throttledReason);
                request.queueForSending(
                    new SecurityResponse(
                        SC_TOO_MANY_REQUESTS,
                        Map.of("Retry-After", "1"),
                        "Authentication service temporarily unavailable, please retry later"
                    )
                );
                return false;
            }

            /*
            Final challenge for failed authentication.
            For example invalid credentials, expired tokens, wrong passwords may prompt this final challenge.
            */
            Optional<SecurityResponse> challengeResponse = Optional.empty();

            if (firstChallengingHttpAuthenticator != null) {

                if (isDebugEnabled) {
                    log.debug("Rerequest with {}", firstChallengingHttpAuthenticator.getClass());
                }

                challengeResponse = firstChallengingHttpAuthenticator.reRequestAuthentication(request, null);
                if (challengeResponse.isPresent()) {
                    if (isDebugEnabled) {
                        log.debug("Rerequest {} failed", firstChallengingHttpAuthenticator.getClass());
                    }
                }
            }

            /*
            Handle anonymous auth.
            Populate thread context with anonymous user is anonymous login requested and no other credentials provided.
             */
            if (authCredentials == null && anonymousAuthEnabled && isRequestForAnonymousLogin(request.params(), request.getHeaders())) {
                if (gRPC) {
                    log.error("Anonymous auth not supported over gRPC");
                    request.queueForSending(new SecurityResponse(SC_BAD_REQUEST, "Anonymous auth not supported over gRPC"));
                    return false;
                }

                User anonymousUser = User.ANONYMOUS;

                final String tenant = resolveTenantFrom(request);
                if (tenant != null) {
                    anonymousUser = anonymousUser.withRequestedTenant(tenant);
                }

                threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, anonymousUser);
                threadPool.getThreadContext().putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, anonymousUser);
                if (isDebugEnabled) {
                    log.debug("Anonymous User is authenticated");
                }
                return true;
            }

            log.warn(
                "Authentication finally failed for {} from {}",
                authCredentials == null ? null : authCredentials.getUsername(),
                remoteAddress
            );
            auditLog.logFailedLogin(authCredentials == null ? null : authCredentials.getUsername(), false, null, request);

            notifyIpAuthFailureListeners(request, authCredentials);

            request.queueForSending(
                challengeResponse.orElseGet(() -> new SecurityResponse(SC_UNAUTHORIZED, "Authentication finally failed"))
            );
            return false;
        }

        return authenticated;
    }

    /**
     * The backend registry may not be initialized due to missing configuration or cluster manager.
     * If not initialized we cannot continue with authenticating "normal" users.
     * (admin/injections still allowed as last resort authentication options).
     * @param request for sending error response if registry misconfigured.
     * @return false if uninitialized.
     */
    private boolean checkInitialized(SecurityRequestChannel request) {
        if (!isInitialized()) {
            StringBuilder error = new StringBuilder("OpenSearch Security not initialized.");
            if (!clusterInfoHolder.hasClusterManager()) {
                error.append(String.format(" %s", ClusterInfoHolder.CLUSTER_MANAGER_NOT_PRESENT));
            }
            log.error("{} (you may need to run securityadmin)", error.toString());
            request.queueForSending(new SecurityResponse(SC_SERVICE_UNAVAILABLE, error.toString()));
            return false;
        }
        return true;
    }

    /**
     * Check the client ip against dynamically updated blocked client registries.
     * Client IPs may become blocked due to rate limiting configurations.
     * @param request for sending error response if client is blocked.
     * @return true if client ip is blocked.
     */
    private boolean checkRemoteAddrBlocked(SecurityRequestChannel request) {
        final boolean isBlockedBasedOnAddress = request.getRemoteAddress()
            .map(InetSocketAddress::getAddress)
            .map(this::isBlocked)
            .orElse(false);
        if (isBlockedBasedOnAddress) {
            if (log.isDebugEnabled()) {
                InetSocketAddress ipAddress = request.getRemoteAddress().orElse(null);
                log.debug(
                    "Rejecting REST request because of blocked address: {}",
                    ipAddress != null ? "/" + ipAddress.getAddress().getHostAddress() : null
                );
            }

            request.queueForSending(new SecurityResponse(SC_UNAUTHORIZED, "Authentication finally failed"));
            return true;
        }
        return false;
    }

    /**
     * Resolve and stash client IP in thread context.
     * @param request with remote address.
     * @return remote address.
     */
    private TransportAddress resolveRemoteAddress(SecurityRequestChannel request) {
        final TransportAddress remoteAddress = xffResolver.resolve(request);
        final boolean isTraceEnabled = log.isTraceEnabled();
        if (isTraceEnabled) {
            log.trace("Rest authentication request from {} [original: {}]", remoteAddress, request.getRemoteAddress().orElse(null));
        }
        threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS, remoteAddress);
        return remoteAddress;
    }

    /**
     * Checks if incoming auth request is from an anonymous user
     * Defaults all requests to yes, to allow anonymous authentication to succeed
     * @param params the query parameters passed in this request
     * @return false only if an explicit `auth_type` param is supplied, and its value is not anonymous, OR
     * if request contains no authorization headers
     * otherwise returns true
     */
    private boolean isRequestForAnonymousLogin(Map<String, String> params, Map<String, List<String>> headers) {
        if (params.containsKey("auth_type")) {
            return params.get("auth_type").equals("anonymous");
        }
        return !headers.containsKey(HttpHeaders.AUTHORIZATION);
    }

    private String resolveTenantFrom(final SecurityRequest request) {
        return Optional.ofNullable(request.header("securitytenant")).orElse(request.header("security_tenant"));
    }

    private void notifyIpAuthFailureListeners(SecurityRequestChannel request, AuthCredentials authCredentials) {
        // A request without credentials cannot guess any, and counting it lets unauthenticated traffic block a shared address.
        // The header check keeps counting a token that its authenticator rejects during extraction, such as an invalid JWT.
        if (authCredentials == null && request.header(HttpHeaders.AUTHORIZATION) == null) {
            return;
        }
        notifyIpAuthFailureListeners(request.getRemoteAddress().map(InetSocketAddress::getAddress).orElse(null), authCredentials, request);
    }

    private void notifyIpAuthFailureListeners(InetAddress remoteAddress, AuthCredentials authCredentials, Object request) {
        for (AuthFailureListener authFailureListener : this.ipAuthFailureListeners) {
            authFailureListener.onAuthFailure(remoteAddress, authCredentials, request);
        }
    }

    /**
     * no auditlog, throw no exception, does also authz for all authorizers
     *
     * @return null if user cannot b authenticated
     */
    private User checkExistsAndAuthz(
        final Cache<String, User> cache,
        final User user,
        final ImpersonationBackend impersonationBackend,
        final Set<AuthorizationBackend> authorizers
    ) {
        if (user == null) {
            return null;
        }

        final boolean isDebugEnabled = log.isDebugEnabled();
        final boolean isTraceEnabled = log.isTraceEnabled();

        try {
            return cache.get(user.getName(), new Callable<User>() { // no cache miss in case of noop
                @Override
                public User call() throws Exception {
                    if (isTraceEnabled) {
                        log.trace(
                            "Credentials for user {} not cached, return from {} backend directly",
                            user.getName(),
                            impersonationBackend.getType()
                        );
                    }

                    Optional<User> impersonatedUser = impersonationBackend.impersonate(user);
                    if (impersonatedUser.isPresent()) {
                        AuthenticationContext context = new AuthenticationContext(new AuthCredentials(user.getName()));
                        return authz(context, impersonatedUser.get(), null, null, authorizers); // no role cache because no miss here in
                                                                                                // case of noop
                    }

                    if (isDebugEnabled) {
                        log.debug("User {} does not exist in {}", user.getName(), impersonationBackend.getType());
                    }
                    return null;
                }
            });
        } catch (Exception e) {
            if (isDebugEnabled) {
                log.debug("Can not check and authorize {} due to ", user.getName(), e);
            }
            return null;
        }
    }

    private User authz(
        AuthenticationContext context,
        User authenticatedUser,
        Cache<RoleCacheKey, Set<String>> roleCache,
        final AuthDomain authDomain,
        final Set<AuthorizationBackend> authorizers
    ) {

        if (authenticatedUser == null) {
            return authenticatedUser;
        }

        // the key holds the roles from authentication, before the authorizers add theirs
        final RoleCacheKey roleCacheKey = roleCache == null
            ? null
            : new RoleCacheKey(authDomain, authenticatedUser.getName(), authenticatedUser.getRoles());

        if (roleCache != null) {

            final Set<String> cachedBackendRoles = roleCache.getIfPresent(roleCacheKey);

            if (cachedBackendRoles != null) {
                return authenticatedUser.withRoles(cachedBackendRoles);
            }
        }

        if (authorizers == null || authorizers.isEmpty()) {
            return authenticatedUser;
        }

        final boolean isTraceEnabled = log.isTraceEnabled();
        for (final AuthorizationBackend ab : authorizers) {
            try {
                if (isTraceEnabled) {
                    log.trace(
                        "Backend roles for {} not cached, return from {} backend directly",
                        authenticatedUser.getName(),
                        ab.getType()
                    );
                }

                authenticatedUser = ab.addRoles(authenticatedUser, context);
            } catch (Exception e) {
                log.error("Cannot retrieve roles for {} from {} due to {}", authenticatedUser, ab.getType(), e.toString(), e);
            }
        }

        if (roleCache != null) {
            roleCache.put(roleCacheKey, new HashSet<String>(authenticatedUser.getRoles()));
        }

        return authenticatedUser;
    }

    /**
     * no auditlog, does also authz for all authorizers
     *
     * @return null if user cannot b authenticated
     * @throws AuthBackendThrottledException if the backend cannot run the check now, for example because the limit on
     *         concurrent password verifications is reached; this is not an authentication failure: the caller notifies
     *         none of this backend's failure listeners, tries the later auth domains and answers 429 if none of them
     *         authenticates the request
     */
    private User authcz(
        final Cache<AuthCredentials, User> cache,
        Cache<RoleCacheKey, Set<String>> roleCache,
        final AuthCredentials ac,
        final AuthDomain authDomain,
        final Set<AuthorizationBackend> authorizers
    ) {
        if (ac == null) {
            return null;
        }

        final AuthenticationBackend authBackend = authDomain.getBackend();
        AuthenticationContext context = new AuthenticationContext(ac);

        try {

            // noop backend configured and no authorizers
            // that mean authc and authz was completely done via HTTP (like JWT or PKI)
            if (authBackend.getClass() == NoOpAuthenticationBackend.class && authorizers.isEmpty()) {
                // no cache
                return authBackend.authenticate(context);
            }

            // A backend that limits its own work (the internal backend limits concurrent password checks) does so
            // inside the Callable, so only the thread that runs the check takes a permit: Guava's cache-loading
            // deduplication makes concurrent callers with the same key wait for that one load.
            try {
                return cache.get(ac, new Callable<User>() {
                    @Override
                    public User call() throws Exception {
                        if (log.isTraceEnabled()) {
                            log.trace(
                                "Credentials for user {} not cached, return from {} backend directly",
                                ac.getUsername(),
                                authBackend.getType()
                            );
                        }
                        final User authenticatedUser = authBackend.authenticate(context);
                        return authz(context, authenticatedUser, roleCache, authDomain, authorizers);
                    }
                });
            } catch (UncheckedExecutionException e) {
                // Guava wraps the Callable's RuntimeExceptions; unwrap so the
                // throttle exception propagates to the caller (see the catch
                // below) and security exceptions follow the original null-return path.
                if (e.getCause() instanceof AuthBackendThrottledException) {
                    throw (AuthBackendThrottledException) e.getCause();
                }
                if (e.getCause() instanceof OpenSearchSecurityException) {
                    throw (OpenSearchSecurityException) e.getCause();
                }
                throw e;
            }
        } catch (AuthBackendThrottledException t) {
            // Propagate the capacity rejection: the caller notifies none of this backend's AuthFailureListeners,
            // tries the other auth domains and answers 429 if none authenticates.
            throw t;
        } catch (Exception e) {
            if (log.isDebugEnabled()) {
                log.debug("Can not authenticate {} due to exception", ac.getUsername(), e);
            }
            return null;
        } finally {
            ac.clearSecrets();
        }
    }

    private User impersonate(final SecurityRequest request, final User originalUser) throws OpenSearchSecurityException {

        final String impersonatedUserHeader = request.header("opendistro_security_impersonate_as");

        if (Strings.isNullOrEmpty(impersonatedUserHeader) || originalUser == null) {
            return null; // nothing to do
        }

        if (!isInitialized()) {
            throw new OpenSearchSecurityException("Could not check for impersonation because OpenSearch Security is not yet initialized");
        }

        if (User.hasReservedPrefix(impersonatedUserHeader)) {
            throw new OpenSearchSecurityException(
                "Cannot impersonate a user with a reserved username prefix '" + User.getReservedPrefix(impersonatedUserHeader) + "'",
                RestStatus.FORBIDDEN
            );
        }

        if (adminDns.isAdminDN(impersonatedUserHeader)) {
            throw new OpenSearchSecurityException(
                "It is not allowed to impersonate as an adminuser  '" + impersonatedUserHeader + "'",
                RestStatus.FORBIDDEN
            );
        }

        if (!adminDns.isRestImpersonationAllowed(originalUser.getName(), impersonatedUserHeader)) {
            throw new OpenSearchSecurityException(
                "'" + originalUser.getName() + "' is not allowed to impersonate as '" + impersonatedUserHeader + "'",
                RestStatus.FORBIDDEN
            );
        } else {
            final boolean isDebugEnabled = log.isDebugEnabled();
            // loop over all http/rest auth domains
            for (final AuthDomain authDomain : restAuthDomains) {
                if (!(authDomain.getBackend() instanceof ImpersonationBackend impersonationBackend)) {
                    continue;
                }

                if (!authDomain.getHttpAuthenticator().supportsImpersonation()) {
                    continue;
                }

                User impersonatedUser = checkExistsAndAuthz(
                    restImpersonationCache,
                    new User(impersonatedUserHeader),
                    impersonationBackend,
                    restAuthorizers
                );

                if (impersonatedUser == null) {
                    log.debug(
                        "Unable to impersonate rest user from '{}' to '{}' because the impersonated user does not exists in {}, try next ...",
                        originalUser.getName(),
                        impersonatedUserHeader,
                        impersonationBackend.getType()
                    );
                    continue;
                }

                if (isDebugEnabled) {
                    log.debug(
                        "Impersonate rest user from '{}' to '{}'",
                        originalUser.toStringWithAttributes(),
                        impersonatedUser.toStringWithAttributes()
                    );
                }

                if (originalUser.getRequestedTenant() != null) {
                    impersonatedUser = impersonatedUser.withRequestedTenant(originalUser.getRequestedTenant());
                }

                return impersonatedUser;
            }

            log.debug(
                "Unable to impersonate rest user from '{}' to '{}' because the impersonated user does not exists",
                originalUser.getName(),
                impersonatedUserHeader
            );
            throw new OpenSearchSecurityException("No such user:" + impersonatedUserHeader, RestStatus.FORBIDDEN);
        }

    }

    /**
     * Checks the client ip block registries. These registries are dynamically updated based on rate limiting settings.
     * @param address client ip
     * @return true if blocked
     */
    private boolean isBlocked(InetAddress address) {
        if (this.ipClientBlockRegistries == null || this.ipClientBlockRegistries.isEmpty()) {
            return false;
        }

        for (ClientBlockRegistry<InetAddress> clientBlockRegistry : ipClientBlockRegistries) {
            if (matchesIgnoreHostPatterns(clientBlockRegistry, address, hostResolverMode)) {
                return false;
            }
            if (clientBlockRegistry.isBlocked(address)) {
                return true;
            }
        }

        return false;
    }

    private static boolean matchesIgnoreHostPatterns(
        ClientBlockRegistry<InetAddress> clientBlockRegistry,
        InetAddress address,
        String hostResolverMode
    ) {
        HostAndCidrMatcher ignoreHostsMatcher = ((AuthFailureListener) clientBlockRegistry).getIgnoreHostsMatcher();
        if (ignoreHostsMatcher == null || address == null) {
            return false;
        }
        return ignoreHostsMatcher.matches(address, hostResolverMode);

    }

    /**
     * Checks the auth backend client block registries for the given auth backend and userName.
     * These registries are dynamically updated and users may appear here due to rate limiting configurations applied
     * to a specific auth backend.
     * @param authBackend the authentication backend type (JWT, LDAP, ect...)
     * @param userName the user
     * @return true if blocked
     */
    private boolean isBlocked(String authBackend, String userName) {

        if (this.authBackendClientBlockRegistries == null) {
            return false;
        }

        Collection<ClientBlockRegistry<String>> clientBlockRegistries = this.authBackendClientBlockRegistries.get(authBackend);

        if (clientBlockRegistries.isEmpty()) {
            return false;
        }

        for (ClientBlockRegistry<String> clientBlockRegistry : clientBlockRegistries) {
            if (clientBlockRegistry.isBlocked(userName)) {
                return true;
            }
        }

        return false;
    }

}
