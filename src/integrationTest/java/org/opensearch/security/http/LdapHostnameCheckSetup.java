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

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.opensearch.test.framework.LdapAuthenticationConfigBuilder;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AuthenticationBackend;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.HttpAuthenticator;
import org.opensearch.test.framework.certificate.TestCertificates;
import org.opensearch.test.framework.ldap.EmbeddedLDAPServer;

import static org.opensearch.security.http.DirectoryInformationTrees.DN_OPEN_SEARCH_PEOPLE_TEST_ORG;
import static org.opensearch.security.http.DirectoryInformationTrees.DN_PEOPLE_TEST_ORG;
import static org.opensearch.security.http.DirectoryInformationTrees.LDIF_DATA;
import static org.opensearch.security.http.DirectoryInformationTrees.PASSWORD_OPEN_SEARCH;
import static org.opensearch.security.http.DirectoryInformationTrees.USERNAME_ATTRIBUTE;
import static org.opensearch.security.http.DirectoryInformationTrees.USER_SEARCH;

/**
 * Shared setup of the tests for the LDAPS hostname check per auth domain ({@code verify_hostnames}, {@code trust_all}).
 *
 * <p>The LDAP server certificate names only {@link #HOST_IN_CERTIFICATE}. The auth domains connect to
 * {@link #HOST_NOT_IN_CERTIFICATE}, which reaches the same server but is not in the certificate.
 */
final class LdapHostnameCheckSetup {

    static final String HOST_IN_CERTIFICATE = "localhost";
    static final String HOST_NOT_IN_CERTIFICATE = "127.0.0.1";

    private LdapHostnameCheckSetup() {}

    static EmbeddedLDAPServer ldapServer(TestCertificates certificates) {
        return new EmbeddedLDAPServer(
            certificates.getRootCertificateData(),
            certificates.issueLdapCertificate(List.of(HOST_IN_CERTIFICATE)),
            LDIF_DATA
        );
    }

    /** HTTP basic auth domain with an LDAP authentication backend, {@code ldap} or {@code ldap2}. */
    static AuthcDomain ldapDomain(String id, int order, String backend, Supplier<Map<String, Object>> config) {
        return new AuthcDomain(id, order).httpAuthenticator(new HttpAuthenticator("basic").challenge(false))
            .backend(new AuthenticationBackend(backend).config(config));
    }

    static Map<String, Object> config(TestCertificates certificates, List<String> hosts, boolean verifyHostnames, String userSearch) {
        return LdapAuthenticationConfigBuilder.config()
            .hosts(hosts)
            .enableSsl(true)
            .verifyHostnames(verifyHostnames)
            .bindDn(DN_OPEN_SEARCH_PEOPLE_TEST_ORG)
            .password(PASSWORD_OPEN_SEARCH)
            .userBase(DN_PEOPLE_TEST_ORG)
            .userSearch(userSearch)
            .usernameAttribute(USERNAME_ATTRIBUTE)
            .penTrustedCasFilePath(certificates.getRootCertificate().getAbsolutePath())
            .build();
    }

    /** {@code trust_all: true} without a trust store, so the domain trusts every server certificate. */
    static Map<String, Object> trustAllConfig(List<String> hosts, String userSearch) {
        Map<String, Object> config = LdapAuthenticationConfigBuilder.config()
            .hosts(hosts)
            .enableSsl(true)
            .bindDn(DN_OPEN_SEARCH_PEOPLE_TEST_ORG)
            .password(PASSWORD_OPEN_SEARCH)
            .userBase(DN_PEOPLE_TEST_ORG)
            .userSearch(userSearch)
            .usernameAttribute(USERNAME_ATTRIBUTE)
            .build();
        config.remove("pemtrustedcas_filepath");
        config.put("trust_all", true);
        return config;
    }

    /** User search that finds only {@code username}, so a domain serves only that user. */
    static String onlyUser(String username) {
        return "(&" + USER_SEARCH + "(uid=" + username + "))";
    }

    /** A local port that nothing listens on. */
    static int closedPort() {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
