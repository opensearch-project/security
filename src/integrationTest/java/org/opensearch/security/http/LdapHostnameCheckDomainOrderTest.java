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
import static org.opensearch.security.http.DirectoryInformationTrees.USER_KIRK;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_SEARCH;
import static org.opensearch.security.http.LdapHostnameCheckSetup.HOST_NOT_IN_CERTIFICATE;
import static org.opensearch.security.http.LdapHostnameCheckSetup.config;
import static org.opensearch.security.http.LdapHostnameCheckSetup.ldapDomain;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

/**
 * An auth domain with {@code verify_hostnames: false} connects to a host that is not in the LDAP server certificate,
 * also when a domain with {@code verify_hostnames: true} is tried before it on every request.
 *
 * <p>In a fresh JVM, the checking domain opens the first LDAP connection, so the JDK has read the JVM-wide
 * {@code com.sun.jndi.ldap.object.disableEndpointIdentification} property before the second domain is tried. Setting
 * the property at that point has no effect, so the second domain must turn the check off for itself.
 */
public class LdapHostnameCheckDomainOrderTest {

    private static final TestCertificates TEST_CERTIFICATES = new TestCertificates();

    private static final EmbeddedLDAPServer ldapServer = LdapHostnameCheckSetup.ldapServer(TEST_CERTIFICATES);

    private static final LocalCluster cluster = new LocalCluster.Builder().testCertificates(TEST_CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(
            ldapDomain(
                "ldap2_verify_hostnames",
                1,
                "ldap2",
                () -> config(TEST_CERTIFICATES, List.of(HOST_NOT_IN_CERTIFICATE + ":" + ldapServer.getLdapTlsPort()), true, USER_SEARCH)
            )
        )
        .authc(
            ldapDomain(
                "ldap_no_hostname_check",
                2,
                "ldap",
                () -> config(TEST_CERTIFICATES, List.of(HOST_NOT_IN_CERTIFICATE + ":" + ldapServer.getLdapTlsPort()), false, USER_SEARCH)
            )
        )
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .build();

    @ClassRule
    public static final RuleChain ruleChain = RuleChain.outerRule(ldapServer).around(cluster);

    @Test
    public void verifyHostnamesFalse_afterDomainThatChecksHostname_authenticatesAgainstHostNotInCertificate() {
        try (TestRestClient client = cluster.getRestClient(USER_KIRK, PASSWORD_KIRK)) {
            HttpResponse response = client.getAuthInfo();

            response.assertStatusCode(200);
            assertThat(response.getTextFromJsonBody("/user_name"), equalTo(USER_KIRK));
        }
    }
}
