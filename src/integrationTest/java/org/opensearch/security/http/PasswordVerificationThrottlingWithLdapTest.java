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

package org.opensearch.security.http;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.awaitility.Awaitility;
import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.RuleChain;

import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.LdapAuthenticationConfigBuilder;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AuthenticationBackend;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.HttpAuthenticator;
import org.opensearch.test.framework.certificate.TestCertificates;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.ldap.EmbeddedLDAPServer;
import org.opensearch.test.framework.log.LogCapturingAppender;
import org.opensearch.test.framework.log.LogsRule;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.in;
import static org.opensearch.security.hash.HashingTests.generateBCryptHash;
import static org.opensearch.security.http.DirectoryInformationTrees.DN_OPEN_SEARCH_PEOPLE_TEST_ORG;
import static org.opensearch.security.http.DirectoryInformationTrees.DN_PEOPLE_TEST_ORG;
import static org.opensearch.security.http.DirectoryInformationTrees.LDIF_DATA;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_JEAN;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_KIRK;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_LEONARD;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_OPEN_SEARCH;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_SPOCK;
import static org.opensearch.security.http.DirectoryInformationTrees.USERNAME_ATTRIBUTE;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_JEAN;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_KIRK;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_LEONARD;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_SEARCH;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_SPOCK;
import static org.opensearch.security.support.ConfigConstants.SECURITY_BACKGROUND_INIT_IF_SECURITYINDEX_NOT_EXIST;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.BASIC_AUTH_DOMAIN_ORDER;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;

/**
 * Internal basic auth at order 0 and LDAP basic auth at order 1, with password verification throttling on and a limit
 * of one. The internal backend checks every login first, also that of an LDAP user, which it does not know. While the
 * only permit is taken, that check is throttled: LDAP still authenticates its users, and a login that no domain
 * authenticates is answered 429.
 */
public class PasswordVerificationThrottlingWithLdapTest {

    private static final String THROTTLE_LOGGER = PasswordVerificationThrottle.class.getName();
    private static final String THROTTLED_CHECK = "Concurrent password verification limit reached, rejecting auth for user ";

    /*
    Each LDAP login has its own user. Logins of one user share a key in the registry's user cache, so a lookup by the LDAP
    domain could wait for another login's internal check of that user and fail with it.
     */
    private static final Map<String, String> LDAP_USERS = Map.of(
        USER_SPOCK,
        PASSWORD_SPOCK,
        USER_KIRK,
        PASSWORD_KIRK,
        USER_JEAN,
        PASSWORD_JEAN,
        USER_LEONARD,
        PASSWORD_LEONARD
    );

    protected static final String SLOW_PASSWORD = "Slow-password-1";
    protected static final String PROBE_PASSWORD = "Probe-password-1";

    private static final TestSecurityConfig.User ADMIN_USER = new TestSecurityConfig.User("admin").roles(ALL_ACCESS);
    /** Its password check takes seconds (bcrypt cost 16), which holds the only permit while the LDAP users log in. */
    protected static final TestSecurityConfig.User SLOW_USER = new TestSecurityConfig.User("slow-user").hash(
        generateBCryptHash(SLOW_PASSWORD, "Y", 16)
    );
    /** Its password check takes about a millisecond (bcrypt cost 4); a wrong password shows whether the permit is taken. */
    protected static final TestSecurityConfig.User PROBE_USER = new TestSecurityConfig.User("probe-user").hash(
        generateBCryptHash(PROBE_PASSWORD, "Y", 4)
    );

    private static final TestCertificates TEST_CERTIFICATES = new TestCertificates();

    public static final EmbeddedLDAPServer embeddedLDAPServer = new EmbeddedLDAPServer(
        TEST_CERTIFICATES.getRootCertificateData(),
        TEST_CERTIFICATES.getLdapCertificateData(),
        LDIF_DATA
    );

    public static LocalCluster cluster = new LocalCluster.Builder().testCertificates(TEST_CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .nodeSettings(
            Map.of(
                ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED,
                true,
                ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS,
                1,
                SECURITY_BACKGROUND_INIT_IF_SECURITYINDEX_NOT_EXIST,
                false
            )
        )
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .authc(
            new AuthcDomain("ldap", BASIC_AUTH_DOMAIN_ORDER + 1, true).httpAuthenticator(new HttpAuthenticator("basic").challenge(false))
                .backend(
                    new AuthenticationBackend("ldap").config(
                        () -> LdapAuthenticationConfigBuilder.config()
                            // the port is known once embeddedLDAPServer has started, hence the Supplier
                            .enableSsl(false)
                            .enableStartTls(false)
                            .hosts(List.of("localhost:" + embeddedLDAPServer.getLdapNonTlsPort()))
                            .bindDn(DN_OPEN_SEARCH_PEOPLE_TEST_ORG)
                            .password(PASSWORD_OPEN_SEARCH)
                            .userBase(DN_PEOPLE_TEST_ORG)
                            .userSearch(USER_SEARCH)
                            .usernameAttribute(USERNAME_ATTRIBUTE)
                            .build()
                    )
                )
        )
        .users(ADMIN_USER, SLOW_USER, PROBE_USER)
        .build();

    @ClassRule
    public static RuleChain ruleChain = RuleChain.outerRule(embeddedLDAPServer).around(cluster);

    @Rule
    public LogsRule logsRule = new LogsRule(THROTTLE_LOGGER);

    @Test
    public void ldapUsersAreAuthenticatedWhileTheInternalPasswordCheckIsThrottled() throws Exception {
        final ExecutorService executor = Executors.newCachedThreadPool();
        try {
            // A slow login takes the only permit. It tries again if a probe held the permit at that moment.
            final Future<Integer> slowLogin = executor.submit(() -> {
                int status;
                do {
                    status = authInfoStatus(SLOW_USER.getName(), SLOW_PASSWORD);
                } while (status == 429);
                return status;
            });
            awaitThePermitIsTaken();

            LogCapturingAppender.enable(THROTTLE_LOGGER); // drops the messages captured so far
            final List<Future<Integer>> ldapLogins = new ArrayList<>();
            for (Map.Entry<String, String> user : LDAP_USERS.entrySet()) {
                ldapLogins.add(executor.submit(() -> authInfoStatus(user.getKey(), user.getValue())));
            }
            final List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> ldapLogin : ldapLogins) {
                statuses.add(ldapLogin.get(60, TimeUnit.SECONDS));
            }

            assertThat("LDAP logins while the internal password check is throttled: " + statuses, statuses, everyItem(equalTo(200)));
            // The internal backend still checked the LDAP users first, and those checks were throttled.
            final List<String> throttledLdapChecks = LDAP_USERS.keySet().stream().map(user -> THROTTLED_CHECK + user).toList();
            assertThat(LogCapturingAppender.getLogMessagesAsString(), hasItem(in(throttledLdapChecks)));
            assertThat("the slow login", slowLogin.get(120, TimeUnit.SECONDS), equalTo(200));
        } finally {
            executor.shutdownNow();
        }
    }

    /**
     * Waits until a probe login with a wrong password is answered 429: its internal check is throttled and no other domain
     * authenticates it, so the slow login holds the only permit. A probe that finds the permit free gets 401.
     */
    private void awaitThePermitIsTaken() {
        final AtomicInteger probes = new AtomicInteger();
        Awaitility.await()
            .alias("the slow login holds the only permit")
            .atMost(Duration.ofSeconds(60))
            .pollInterval(Duration.ofMillis(20))
            // A new wrong password each time: a remembered failed check would not need the permit.
            .until(() -> authInfoStatus(PROBE_USER.getName(), "Wrong-password-" + probes.incrementAndGet()), equalTo(429));
    }

    private static int authInfoStatus(final String user, final String password) {
        try (TestRestClient client = cluster.getRestClient(user, password)) {
            return client.getAuthInfo().getStatusCode();
        }
    }
}
