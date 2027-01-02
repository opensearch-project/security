/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 */

package org.opensearch.security.http;

import java.security.KeyPair;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.RuleChain;

import org.opensearch.test.framework.AuthorizationBackend;
import org.opensearch.test.framework.AuthzDomain;
import org.opensearch.test.framework.JwtConfigBuilder;
import org.opensearch.test.framework.LdapAuthorizationConfigBuilder;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.certificate.TestCertificates;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;
import org.opensearch.test.framework.ldap.EmbeddedLDAPServer;
import org.opensearch.transport.client.Client;

import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.security.http.DirectoryInformationTrees.CN_GROUP_CREW;
import static org.opensearch.security.http.DirectoryInformationTrees.DN_GROUPS_TEST_ORG;
import static org.opensearch.security.http.DirectoryInformationTrees.DN_OPEN_SEARCH_PEOPLE_TEST_ORG;
import static org.opensearch.security.http.DirectoryInformationTrees.DN_PEOPLE_TEST_ORG;
import static org.opensearch.security.http.DirectoryInformationTrees.LDIF_DATA;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_OPEN_SEARCH;
import static org.opensearch.security.http.DirectoryInformationTrees.USERNAME_ATTRIBUTE;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_SEARCH;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_SPOCK;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.BASIC_AUTH_DOMAIN_ORDER;

/**
 * Backend roles from a JWT combined with LDAP authorization. The roles a request gets must come from its own token: roles
 * of an earlier token of the same subject must not be kept, whether LDAP is skipped for the subject or adds its groups.
 */
public class JwtLdapAuthorizationRoleCacheTest {

    private static final KeyPair KEY_PAIR = Keys.keyPairFor(SignatureAlgorithm.RS256);
    private static final String PUBLIC_KEY = new String(Base64.getEncoder().encode(KEY_PAIR.getPublic().getEncoded()), US_ASCII);
    private static final String JWT_HEADER = "jwt-auth";
    private static final List<String> CLAIM_USERNAME = List.of("preferred-username");
    private static final List<String> CLAIM_ROLES = List.of("groups");

    /** Subjects with this prefix skip the LDAP lookup, so their backend roles come from the token only. */
    private static final String SKIPPED_SUBJECT_PREFIX = "oidc-";
    private static final String SKIPPED_SUBJECT = SKIPPED_SUBJECT_PREFIX + "alice";

    private static final String GROUP_A = "group_a";
    private static final String GROUP_B = "group_b";
    private static final String INDEX_A = "index-a";
    private static final String INDEX_B = "index-b";

    private static final Role READ_INDEX_A = new Role("read_index_a").indexPermissions("read").on(INDEX_A);
    private static final Role READ_INDEX_B = new Role("read_index_b").indexPermissions("read").on(INDEX_B);

    private static final JwtAuthorizationHeaderFactory TOKENS = new JwtAuthorizationHeaderFactory(
        KEY_PAIR.getPrivate(),
        CLAIM_USERNAME,
        CLAIM_ROLES,
        JWT_HEADER
    );

    private static final TestCertificates TEST_CERTIFICATES = new TestCertificates();

    public static final EmbeddedLDAPServer embeddedLDAPServer = new EmbeddedLDAPServer(
        TEST_CERTIFICATES.getRootCertificateData(),
        TEST_CERTIFICATES.getLdapCertificateData(),
        LDIF_DATA
    );

    public static final LocalCluster cluster = new LocalCluster.Builder().testCertificates(TEST_CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .authc(
            new TestSecurityConfig.AuthcDomain("jwt", BASIC_AUTH_DOMAIN_ORDER - 1).jwtHttpAuthenticator(
                new JwtConfigBuilder().jwtHeader(JWT_HEADER)
                    .signingKey(List.of(PUBLIC_KEY))
                    .subjectKey(CLAIM_USERNAME)
                    .rolesKey(CLAIM_ROLES)
            ).backend("noop")
        )
        .authz(
            new AuthzDomain("ldap2_roles").httpEnabled(true)
                .authorizationBackend(
                    new AuthorizationBackend("ldap2").config(
                        () -> new LdapAuthorizationConfigBuilder().hosts(List.of("localhost:" + embeddedLDAPServer.getLdapNonTlsPort()))
                            .enableSsl(false)
                            .bindDn(DN_OPEN_SEARCH_PEOPLE_TEST_ORG)
                            .password(PASSWORD_OPEN_SEARCH)
                            .userBase(DN_PEOPLE_TEST_ORG)
                            .userSearch(USER_SEARCH)
                            .usernameAttribute(USERNAME_ATTRIBUTE)
                            .roleBase(DN_GROUPS_TEST_ORG)
                            .roleSearch("(uniqueMember={0})")
                            .userRoleAttribute(null)
                            .userRoleName("disabled")
                            .roleName("cn")
                            .resolveNestedRoles(true)
                            .skipUsers(List.of(SKIPPED_SUBJECT_PREFIX + "*"))
                            .build()
                    )
                )
        )
        .roles(READ_INDEX_A, READ_INDEX_B)
        .rolesMapping(
            new TestSecurityConfig.RoleMapping(READ_INDEX_A.getName()).backendRoles(GROUP_A),
            new TestSecurityConfig.RoleMapping(READ_INDEX_B.getName()).backendRoles(GROUP_B)
        )
        .build();

    @ClassRule
    public static final RuleChain ruleChain = RuleChain.outerRule(embeddedLDAPServer).around(cluster);

    @BeforeClass
    public static void createTestData() {
        try (Client client = cluster.getInternalNodeClient()) {
            client.prepareIndex(INDEX_A).setId("1").setRefreshPolicy(IMMEDIATE).setSource(Map.of("field", "a")).get();
            client.prepareIndex(INDEX_B).setId("1").setRefreshPolicy(IMMEDIATE).setSource(Map.of("field", "b")).get();
        }
    }

    @Test
    public void skippedSubject_tokenWithoutAGroupLosesItsPermissions() {
        try (TestRestClient client = cluster.getRestClient(TOKENS.generateValidToken(SKIPPED_SUBJECT, GROUP_A, GROUP_B))) {
            assertThat(client.getAuthInfo().getTextArrayFromJsonBody("/backend_roles"), containsInAnyOrder(GROUP_A, GROUP_B));
            client.get(INDEX_B + "/_search").assertStatusCode(200);
        }

        try (TestRestClient client = cluster.getRestClient(TOKENS.generateValidToken(SKIPPED_SUBJECT, GROUP_A))) {
            HttpResponse authInfo = client.getAuthInfo();
            assertThat(authInfo.getTextArrayFromJsonBody("/backend_roles"), containsInAnyOrder(GROUP_A));
            assertThat(authInfo.getTextArrayFromJsonBody("/roles"), containsInAnyOrder(READ_INDEX_A.getName()));
            client.get(INDEX_A + "/_search").assertStatusCode(200);
            client.get(INDEX_B + "/_search").assertStatusCode(403);
        }
    }

    @Test
    public void ldapUser_ldapGroupsAreAddedToTheRolesOfTheCurrentToken() {
        try (TestRestClient client = cluster.getRestClient(TOKENS.generateValidToken(USER_SPOCK, GROUP_B))) {
            assertThat(client.getAuthInfo().getTextArrayFromJsonBody("/backend_roles"), containsInAnyOrder(GROUP_B, CN_GROUP_CREW));
            client.get(INDEX_B + "/_search").assertStatusCode(200);
        }

        try (TestRestClient client = cluster.getRestClient(TOKENS.generateValidToken(USER_SPOCK))) {
            assertThat(client.getAuthInfo().getTextArrayFromJsonBody("/backend_roles"), containsInAnyOrder(CN_GROUP_CREW));
            client.get(INDEX_B + "/_search").assertStatusCode(403);
        }
    }
}
