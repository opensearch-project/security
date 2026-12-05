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
import static org.opensearch.security.http.LdapHostnameCheckSetup.HOST_IN_CERTIFICATE;
import static org.opensearch.security.http.LdapHostnameCheckSetup.HOST_NOT_IN_CERTIFICATE;
import static org.opensearch.security.http.LdapHostnameCheckSetup.closedPort;
import static org.opensearch.security.http.LdapHostnameCheckSetup.config;
import static org.opensearch.security.http.LdapHostnameCheckSetup.ldapDomain;
import static org.opensearch.security.http.LdapHostnameCheckSetup.onlyUser;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

/**
 * An auth domain with {@code verify_hostnames: true} rejects a host that is not in the LDAP server certificate, also
 * after a domain with {@code verify_hostnames: false} has connected.
 *
 * <p>The checking domain lists a second host that the certificate names but that does not accept connections.
 * ldaptive's own hostname check accepts a certificate that names any of the configured hosts, so only JNDI's check
 * rejects the first host. A domain that turned JNDI's check off for the whole JVM, through the
 * {@code com.sun.jndi.ldap.object.disableEndpointIdentification} property, would let the first host through.
 *
 * <p>The first domain is tried first and fails after it has connected, because its user search finds nobody.
 */
public class LdapHostnameCheckFailoverTest {

    private static final TestCertificates TEST_CERTIFICATES = new TestCertificates();

    private static final EmbeddedLDAPServer ldapServer = LdapHostnameCheckSetup.ldapServer(TEST_CERTIFICATES);

    private static final int CLOSED_PORT = closedPort();

    private static final LocalCluster cluster = new LocalCluster.Builder().testCertificates(TEST_CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(
            ldapDomain(
                "ldap_no_hostname_check",
                1,
                "ldap",
                () -> config(
                    TEST_CERTIFICATES,
                    List.of(HOST_NOT_IN_CERTIFICATE + ":" + ldapServer.getLdapTlsPort()),
                    false,
                    "(uid=nobody-{0})"
                )
            )
        )
        .authc(
            ldapDomain(
                "ldap2_verify_hostnames_failover",
                2,
                "ldap2",
                () -> config(
                    TEST_CERTIFICATES,
                    List.of(HOST_NOT_IN_CERTIFICATE + ":" + ldapServer.getLdapTlsPort(), HOST_IN_CERTIFICATE + ":" + CLOSED_PORT),
                    true,
                    onlyUser(USER_KIRK)
                )
            )
        )
        .authc(
            ldapDomain(
                "ldap2_verify_hostnames_host_in_certificate",
                3,
                "ldap2",
                () -> config(
                    TEST_CERTIFICATES,
                    List.of(HOST_IN_CERTIFICATE + ":" + ldapServer.getLdapTlsPort()),
                    true,
                    onlyUser(USER_SPOCK)
                )
            )
        )
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .build();

    @ClassRule
    public static final RuleChain ruleChain = RuleChain.outerRule(ldapServer).around(cluster);

    @Test
    public void verifyHostnamesTrue_afterDomainWithoutHostnameCheck_rejectsHostNotInCertificate() {
        try (TestRestClient client = cluster.getRestClient(USER_KIRK, PASSWORD_KIRK)) {
            HttpResponse response = client.getAuthInfo();

            response.assertStatusCode(401);
        }
    }

    @Test
    public void verifyHostnamesTrue_hostInCertificate_authenticates() {
        try (TestRestClient client = cluster.getRestClient(USER_SPOCK, PASSWORD_SPOCK)) {
            HttpResponse response = client.getAuthInfo();

            response.assertStatusCode(200);
            assertThat(response.getTextFromJsonBody("/user_name"), equalTo(USER_SPOCK));
        }
    }
}
