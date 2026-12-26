/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.security.auth;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLEngine;

import com.google.common.collect.ImmutableMultimap;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.internal.NoOpAuthenticationBackend;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.securityconf.DynamicConfigModel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import org.ldaptive.LdapEntry;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Backend roles cached by {@link BackendRegistry} after the authorizers ran. Authenticators such as JWT, OIDC and proxy
 * authentication take backend roles from the request, and authorizers can resolve different roles for the same name in
 * different auth domains, so roles resolved for one request must not be reused for a request of the same user that brings
 * other roles or comes through another auth domain.
 */
public class BackendRegistryRoleCacheTest {

    private static final String DIRECTORY_GROUP = "directory_group";

    private final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
    private final ThreadPool threadPool = mock(ThreadPool.class);
    private final AdminDNs adminDns = mock(AdminDNs.class);
    private final XFFResolver xffResolver = mock(XFFResolver.class);
    private final ClusterInfoHolder clusterInfoHolder = mock(ClusterInfoHolder.class);

    private final AtomicInteger authorizerCalls = new AtomicInteger();

    @Before
    public void setUp() {
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        when(adminDns.isAdmin(any())).thenReturn(false);
        when(adminDns.isAdminDN(any())).thenReturn(false);
        when(clusterInfoHolder.hasClusterManager()).thenReturn(true);
        when(xffResolver.resolve(any())).thenReturn(new TransportAddress(new InetSocketAddress("10.0.0.1", 9200)));
    }

    @Test
    public void tokenWithFewerRolesDoesNotKeepRolesOfAnEarlierToken() {
        BackendRegistry registry = registry(tokenDomain(), passThroughAuthorizer());

        assertThat(login(registry, token("alice", "group_a", "group_b")).getRoles(), containsInAnyOrder("group_a", "group_b"));
        assertThat(login(registry, token("alice", "group_a")).getRoles(), containsInAnyOrder("group_a"));
    }

    @Test
    public void authorizerRolesAreAddedToTheRolesOfTheCurrentToken() {
        BackendRegistry registry = registry(tokenDomain(), directoryAuthorizer());

        assertThat(
            login(registry, token("alice", "group_a", "group_b")).getRoles(),
            containsInAnyOrder("group_a", "group_b", DIRECTORY_GROUP)
        );
        assertThat(login(registry, token("alice", "group_a")).getRoles(), containsInAnyOrder("group_a", DIRECTORY_GROUP));
        assertThat(login(registry, token("alice")).getRoles(), containsInAnyOrder(DIRECTORY_GROUP));
    }

    @Test
    public void repeatedTokenRolesAreServedFromTheCache() {
        BackendRegistry registry = registry(tokenDomain(), directoryAuthorizer());

        for (int i = 0; i < 3; i++) {
            assertThat(login(registry, token("alice", "group_a")).getRoles(), containsInAnyOrder("group_a", DIRECTORY_GROUP));
        }

        assertThat(authorizerCalls.get(), is(1));
    }

    @Test
    public void eachDistinctSetOfTokenRolesIsResolvedOnce() {
        BackendRegistry registry = registry(tokenDomain(), directoryAuthorizer());

        login(registry, token("alice", "group_a", "group_b"));
        login(registry, token("alice", "group_a"));
        login(registry, token("alice", "group_a", "group_b"));
        login(registry, token("alice", "group_a"));

        assertThat(authorizerCalls.get(), is(2));
    }

    @Test
    public void tokenRolesAreComparedAsASet() {
        BackendRegistry registry = registry(tokenDomain(), directoryAuthorizer());

        login(registry, token("alice", "group_a", "group_b"));
        login(registry, token("alice", "group_b", "group_a"));

        assertThat(authorizerCalls.get(), is(1));
    }

    @Test
    public void usersDoNotShareCachedRoles() {
        BackendRegistry registry = registry(tokenDomain(), passThroughAuthorizer());

        login(registry, token("alice", "group_b"));

        assertThat(login(registry, token("bob", "group_a")).getRoles(), containsInAnyOrder("group_a"));
    }

    @Test
    public void flushingAUserDropsAllOfItsCachedRoles() {
        BackendRegistry registry = registry(tokenDomain(), directoryAuthorizer());
        login(registry, token("alice", "group_a"));
        login(registry, token("alice", "group_b"));
        login(registry, token("bob", "group_a"));

        registry.invalidateUserCache(new String[] { "alice" });
        login(registry, token("alice", "group_a"));
        login(registry, token("alice", "group_b"));
        login(registry, token("bob", "group_a"));

        // three resolved before the flush, two again for alice, none for bob
        assertThat(authorizerCalls.get(), is(5));
    }

    @Test
    public void flushingTheCacheDropsAllCachedRoles() {
        BackendRegistry registry = registry(tokenDomain(), directoryAuthorizer());
        login(registry, token("alice", "group_a"));

        registry.invalidateCache();
        login(registry, token("alice", "group_a"));

        assertThat(authorizerCalls.get(), is(2));
    }

    @Test
    public void ldapLoginDoesNotGiveItsDirectoryGroupsToATokenLoginOfTheSameName() {
        BackendRegistry registry = registry(List.of(tokenDomain(), ldapDomain()), dnOnlyAuthorizer());

        assertThat(login(registry, basic("spock")).getRoles(), containsInAnyOrder(DIRECTORY_GROUP));
        assertThat(login(registry, token("spock", "group_a")).getRoles(), containsInAnyOrder("group_a"));
        assertThat(login(registry, token("spock")).getRoles(), is(empty()));
    }

    @Test
    public void tokenLoginDoesNotHideTheDirectoryGroupsOfAnLdapLoginOfTheSameName() {
        BackendRegistry registry = registry(List.of(tokenDomain(), ldapDomain()), dnOnlyAuthorizer());

        assertThat(login(registry, token("spock")).getRoles(), is(empty()));
        assertThat(login(registry, basic("spock")).getRoles(), containsInAnyOrder(DIRECTORY_GROUP));
    }

    @Test
    public void eachAuthDomainResolvesAndCachesItsOwnRoles() {
        BackendRegistry registry = registry(List.of(tokenDomain(), ldapDomain()), dnOnlyAuthorizer());

        // both logins bring no backend roles, so only the auth domain tells them apart
        login(registry, token("spock"));
        login(registry, basic("spock"));
        login(registry, token("spock"));

        // one resolution per auth domain; the second token login is served from the cache
        assertThat(authorizerCalls.get(), is(2));
    }

    @Test
    public void passwordLoginsKeepUsingTheUserCache() {
        AtomicInteger authentications = new AtomicInteger();
        BackendRegistry registry = registry(basicDomain(authentications), directoryAuthorizer());

        assertThat(login(registry, basic("carol")).getRoles(), containsInAnyOrder("internal_role", DIRECTORY_GROUP));
        assertThat(login(registry, basic("carol")).getRoles(), containsInAnyOrder("internal_role", DIRECTORY_GROUP));

        assertThat(authentications.get(), is(1));
        assertThat(authorizerCalls.get(), is(1));
    }

    private BackendRegistry registry(AuthDomain domain, AuthorizationBackend authorizer) {
        return registry(List.of(domain), authorizer);
    }

    private BackendRegistry registry(List<AuthDomain> domains, AuthorizationBackend authorizer) {
        BackendRegistry registry = new BackendRegistry(
            Settings.EMPTY,
            adminDns,
            xffResolver,
            mock(AuditLog.class),
            threadPool,
            clusterInfoHolder,
            new PasswordVerificationThrottle(Settings.EMPTY)
        );
        DynamicConfigModel dcm = mock(DynamicConfigModel.class);
        when(dcm.isAnonymousAuthenticationEnabled()).thenReturn(false);
        when(dcm.getRestAuthDomains()).thenReturn(new TreeSet<>(domains));
        when(dcm.getRestAuthorizers()).thenReturn(Set.of(authorizer));
        when(dcm.getIpAuthFailureListeners()).thenReturn(List.of());
        when(dcm.getAuthBackendFailureListeners()).thenReturn(ImmutableMultimap.of());
        when(dcm.getIpClientBlockRegistries()).thenReturn(List.of());
        when(dcm.getAuthBackendClientBlockRegistries()).thenReturn(ImmutableMultimap.of());
        when(dcm.getHostsResolverMode()).thenReturn("ip-only");
        registry.onDynamicConfigModelChanged(dcm);
        return registry;
    }

    /** Like the JWT and OIDC authenticators: a subject and the roles claim, without a password. */
    private static AuthDomain tokenDomain() {
        HTTPAuthenticator authenticator = mock(HTTPAuthenticator.class);
        when(authenticator.getType()).thenReturn("jwt");
        when(authenticator.extractCredentials(any(), any())).thenAnswer(invocation -> {
            TestRequest request = invocation.getArgument(0);
            return request.withPassword ? null : new AuthCredentials(request.user, request.roles).markComplete();
        });
        return new AuthDomain(new NoOpAuthenticationBackend(Settings.EMPTY, null), authenticator, false, 0);
    }

    private static HTTPAuthenticator basicAuthenticator() {
        HTTPAuthenticator authenticator = mock(HTTPAuthenticator.class);
        when(authenticator.getType()).thenReturn("basic");
        when(authenticator.extractCredentials(any(), any())).thenAnswer(invocation -> {
            TestRequest request = invocation.getArgument(0);
            return request.withPassword
                ? new AuthCredentials(request.user, "secret".getBytes(StandardCharsets.UTF_8)).markComplete()
                : null;
        });
        return authenticator;
    }

    /** Like the LDAP authentication backends: passes the LDAP entry it found to the authorizers. */
    private static AuthDomain ldapDomain() {
        AuthenticationBackend backend = mock(AuthenticationBackend.class);
        when(backend.getType()).thenReturn("ldap");
        when(backend.authenticate(any())).thenAnswer(invocation -> {
            AuthenticationContext context = invocation.getArgument(0);
            String username = context.getCredentials().getUsername();
            context.addContextData(LdapEntry.class, new LdapEntry("cn=" + username + ",ou=people,o=test.org"));
            return new User(username);
        });
        return new AuthDomain(backend, basicAuthenticator(), false, 1);
    }

    private static AuthDomain basicDomain(AtomicInteger authentications) {
        HTTPAuthenticator authenticator = basicAuthenticator();
        AuthenticationBackend backend = mock(AuthenticationBackend.class);
        when(backend.getType()).thenReturn("internal");
        when(backend.authenticate(any())).thenAnswer(invocation -> {
            authentications.incrementAndGet();
            AuthenticationContext context = invocation.getArgument(0);
            return new User(context.getCredentials().getUsername()).withRoles("internal_role");
        });
        return new AuthDomain(backend, authenticator, false, 0);
    }

    /** Adds no roles, like LDAP authorization with skip_users matching the user. */
    private AuthorizationBackend passThroughAuthorizer() {
        AuthorizationBackend authorizer = mock(AuthorizationBackend.class);
        when(authorizer.getType()).thenReturn("noop");
        when(authorizer.addRoles(any(), any())).thenAnswer(invocation -> {
            authorizerCalls.incrementAndGet();
            return invocation.getArgument(0);
        });
        return authorizer;
    }

    /**
     * Like LDAP authorization with skip_users matching only names that are not DNs: it adds its group for a user an LDAP
     * authentication backend found, and skips users of other auth domains.
     */
    private AuthorizationBackend dnOnlyAuthorizer() {
        AuthorizationBackend authorizer = mock(AuthorizationBackend.class);
        when(authorizer.getType()).thenReturn("ldap2");
        when(authorizer.addRoles(any(), any())).thenAnswer(invocation -> {
            authorizerCalls.incrementAndGet();
            User user = invocation.getArgument(0);
            AuthenticationContext context = invocation.getArgument(1);
            return context.getContextData(LdapEntry.class).isPresent() ? user.withRoles(DIRECTORY_GROUP) : user;
        });
        return authorizer;
    }

    /** Adds a group of its own, like LDAP authorization. */
    private AuthorizationBackend directoryAuthorizer() {
        AuthorizationBackend authorizer = mock(AuthorizationBackend.class);
        when(authorizer.getType()).thenReturn("ldap");
        when(authorizer.addRoles(any(), any())).thenAnswer(invocation -> {
            authorizerCalls.incrementAndGet();
            User user = invocation.getArgument(0);
            return user.withRoles(DIRECTORY_GROUP);
        });
        return authorizer;
    }

    /** One login in a fresh thread context, as each REST request gets. */
    private User login(BackendRegistry registry, TestRequest request) {
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            assertTrue("authentication failed for " + request.user, registry.authenticate(request));
            return threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        }
    }

    private static TestRequest token(String user, String... roles) {
        return new TestRequest(user, false, roles);
    }

    private static TestRequest basic(String user) {
        return new TestRequest(user, true);
    }

    private static final class TestRequest implements SecurityRequestChannel {

        private final String user;
        private final boolean withPassword;
        private final String[] roles;
        private SecurityResponse queued;

        private TestRequest(String user, boolean withPassword, String... roles) {
            this.user = user;
            this.withPassword = withPassword;
            this.roles = roles;
        }

        @Override
        public Optional<InetSocketAddress> getRemoteAddress() {
            return Optional.of(new InetSocketAddress("10.0.0.1", 43210));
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
            this.queued = response;
        }

        @Override
        public Optional<SecurityResponse> getQueuedResponse() {
            return Optional.ofNullable(queued);
        }
    }
}
