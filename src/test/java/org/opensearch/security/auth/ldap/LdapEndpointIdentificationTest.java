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

package org.opensearch.security.auth.ldap;

import java.security.cert.CertificateException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.apache.commons.lang3.exception.ExceptionUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.function.ThrowingRunnable;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.ldap.backend.LDAPAuthorizationBackend;
import org.opensearch.security.auth.ldap.srv.EmbeddedLDAPServer;
import org.opensearch.security.auth.ldap.util.ConfigConstants;
import org.opensearch.security.auth.ldap2.LDAPConnectionFactoryFactory;
import org.opensearch.security.ssl.util.SSLConfigConstants;
import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.test.MockLogAppender;

import org.ldaptive.Connection;
import org.ldaptive.ConnectionFactory;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

/**
 * {@code verify_hostnames: false} and {@code trust_all: true} turn off the LDAPS hostname check for their own auth
 * domain only, without the JVM-wide {@code com.sun.jndi.ldap.object.disableEndpointIdentification} property.
 *
 * <p>The server certificate ({@code CN=spock}, no subject alternative names) is signed by the trusted CA but does not
 * name {@code localhost}, the host the tests connect to. Each test that disables the check for one domain then connects
 * from a second domain with {@code verify_hostnames: true}, which must still fail.
 */
public class LdapEndpointIdentificationTest {

    private static EmbeddedLDAPServer ldapServer;
    private static int ldapsPort;

    @BeforeClass
    public static void startLdapServer() throws Exception {
        ldapServer = new EmbeddedLDAPServer("ldap/spock-keystore");
        ldapServer.applyLdif("base.ldif");
        ldapsPort = ldapServer.getLdapsPort();
    }

    @AfterClass
    public static void stopLdapServer() throws Exception {
        if (ldapServer != null) {
            ldapServer.stop();
        }
    }

    @Test
    public void ldap_verifyHostnamesFalse_connectsToHostNotInCertificate_otherDomainStillChecksHostname() throws Exception {
        connectLdap(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, false).build());

        assertCertificateRejected(() -> connectLdap(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, true).build()));
        assertCertificateRejected(() -> connectLdap2(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, true).build()));
    }

    @Test
    public void ldap_trustAll_connectsToHostNotInCertificate_otherDomainStillChecksHostname() throws Exception {
        connectLdap(trustStoreSettings().put(ConfigConstants.LDAPS_TRUST_ALL, true).build());

        assertCertificateRejected(() -> connectLdap(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, true).build()));
    }

    @Test
    public void ldap_verifyHostnamesFalse_untrustedCa_isRejected() throws Exception {
        assertCertificateRejected(() -> connectLdap(otherCaSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, false).build()));
    }

    @Test
    public void ldap2_verifyHostnamesFalse_connectsToHostNotInCertificate_otherDomainStillChecksHostname() throws Exception {
        connectLdap2(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, false).build());

        assertCertificateRejected(() -> connectLdap2(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, true).build()));
        assertCertificateRejected(() -> connectLdap(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, true).build()));
    }

    @Test
    public void ldap2_trustAll_connectsToHostNotInCertificate_otherDomainStillChecksHostname() throws Exception {
        connectLdap2(trustStoreSettings().put(ConfigConstants.LDAPS_TRUST_ALL, true).build());

        assertCertificateRejected(() -> connectLdap2(trustStoreSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, true).build()));
    }

    @Test
    public void ldap2_verifyHostnamesFalse_untrustedCa_isRejected() throws Exception {
        assertCertificateRejected(() -> connectLdap2(otherCaSettings().put(ConfigConstants.LDAPS_VERIFY_HOSTNAMES, false).build()));
    }

    private static void connectLdap(Settings settings) throws Exception {
        ConnectionFactory factory = LDAPAuthorizationBackend.getConnectionFactory(settings, null);
        try (Connection connection = factory.getConnection()) {
            connection.open();
            assertThat(connection.isOpen(), is(true));
        } finally {
            factory.close();
        }
    }

    private static void connectLdap2(Settings settings) throws Exception {
        ConnectionFactory factory = new LDAPConnectionFactoryFactory(settings, null).createBasicConnectionFactory();
        try (Connection connection = factory.getConnection()) {
            connection.open();
            assertThat(connection.isOpen(), is(true));
        } finally {
            factory.close();
        }
    }

    private static void assertCertificateRejected(ThrowingRunnable connect) throws Exception {
        // ldaptive 2.3.2 can lose the handshake exception if Netty removes the SSL handler before
        // waitForSSLHandshake reads it. Require the certificate failure from the caller or the I/O thread.
        try (var appender = MockLogAppender.createForLoggers(LogManager.getLogger("org.ldaptive.transport.netty.NettyConnection"))) {
            CountDownLatch rejected = new CountDownLatch(1);
            appender.addExpectation(new MockLogAppender.LoggingExpectation() {
                @Override
                public void match(LogEvent event) {
                    if (ExceptionUtils.indexOfType(event.getThrown(), CertificateException.class) >= 0) {
                        rejected.countDown();
                    }
                }

                @Override
                public void assertMatched() {
                    assertThat(rejected.getCount(), is(0L));
                }
            });
            Exception e = assertThrows(Exception.class, connect);
            if (ExceptionUtils.indexOfType(e, CertificateException.class) < 0) {
                assertThat(ExceptionUtils.getStackTrace(e), rejected.await(5, TimeUnit.SECONDS), is(true));
            }
        }
    }

    private static Settings.Builder trustStoreSettings() {
        return baseSettings().put(
            SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH,
            FileHelper.resolveStore("ldap/truststore").path()
        );
    }

    private static Settings.Builder otherCaSettings() {
        return baseSettings().put(
            ConfigConstants.LDAPS_PEMTRUSTEDCAS_FILEPATH,
            FileHelper.getAbsoluteFilePathFromClassPath("ssl/root-ca-other.pem")
        );
    }

    private static Settings.Builder baseSettings() {
        return Settings.builder()
            .putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapsPort)
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put("path.home", ".");
    }
}
