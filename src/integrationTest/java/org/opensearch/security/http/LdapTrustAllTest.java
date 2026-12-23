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

import java.util.List;

import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.RuleChain;

import org.opensearch.test.framework.certificate.TestCertificates;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;
import org.opensearch.test.framework.ldap.EmbeddedLDAPServer;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_KIRK;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_SPOCK;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_KIRK;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_SPOCK;
import static org.opensearch.security.http.LdapHostnameCheckSetup.HOST_NOT_IN_CERTIFICATE;
import static org.opensearch.security.http.LdapHostnameCheckSetup.ldapDomain;
import static org.opensearch.security.http.LdapHostnameCheckSetup.onlyUser;
import static org.opensearch.security.http.LdapHostnameCheckSetup.trustAllConfig;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

/**
 * {@code trust_all: true} without a trust store connects to a host that is not in the LDAP server certificate, with
 * both backends and without the JVM-wide {@code com.sun.jndi.ldap.object.disableEndpointIdentification} property.
 *
 * <p>The {@code ldap2} domain is tried first, so in a fresh JVM it opens the first LDAP connection. The JDK reads the
 * property only then, so a domain cannot turn the check off afterwards by setting it.
 */
public class LdapTrustAllTest {

    private static final TestCertificates TEST_CERTIFICATES = new TestCertificates();

    private static final EmbeddedLDAPServer ldapServer = LdapHostnameCheckSetup.ldapServer(TEST_CERTIFICATES);

    private static final LocalCluster cluster = new LocalCluster.Builder().testCertificates(TEST_CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(
            ldapDomain(
                "ldap2_trust_all",
                1,
                "ldap2",
                () -> trustAllConfig(List.of(HOST_NOT_IN_CERTIFICATE + ":" + ldapServer.getLdapTlsPort()), onlyUser(USER_KIRK))
            )
        )
        .authc(
            ldapDomain(
                "ldap_trust_all",
                2,
                "ldap",
                () -> trustAllConfig(List.of(HOST_NOT_IN_CERTIFICATE + ":" + ldapServer.getLdapTlsPort()), onlyUser(USER_SPOCK))
            )
        )
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .build();

    @ClassRule
    public static final RuleChain ruleChain = RuleChain.outerRule(ldapServer).around(cluster);

    @Test
    public void ldap2_trustAll_authenticatesAgainstHostNotInCertificate() {
        try (TestRestClient client = cluster.getRestClient(USER_KIRK, PASSWORD_KIRK)) {
            HttpResponse response = client.getAuthInfo();

            response.assertStatusCode(200);
            assertThat(response.getTextFromJsonBody("/user_name"), equalTo(USER_KIRK));
        }
    }

    @Test
    public void ldap_trustAll_authenticatesAgainstHostNotInCertificate() {
        try (TestRestClient client = cluster.getRestClient(USER_SPOCK, PASSWORD_SPOCK)) {
            HttpResponse response = client.getAuthInfo();

            response.assertStatusCode(200);
            assertThat(response.getTextFromJsonBody("/user_name"), equalTo(USER_SPOCK));
        }
    }
}
