/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.ssl;

import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.TrustManagerFactory;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.OpenSearchException;
import org.opensearch.common.settings.MockSecureSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.env.Environment;
import org.opensearch.env.TestEnvironment;
import org.opensearch.security.ssl.config.CertType;
import org.opensearch.security.support.PemKeyReader;

import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.DecoderException;
import io.netty.handler.ssl.SslHandler;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED;
import static org.junit.Assert.assertThrows;

/**
 * A node with {@code keystore_type: PKCS11} does its TLS handshakes with a key that stays on the token.
 */
public class TokenKeyHandshakeTest {

    private static final String PIN = "pin-of-the-software-token";
    private static final String NODE = "CN=node";

    @ClassRule
    public static final CertificatesRule certificates = new CertificatesRule(false);

    private static X509Certificate ca;
    private static X509Certificate otherCa;
    private static SoftwareTokenProvider token;

    @BeforeClass
    public static void createToken() throws Exception {
        final KeyPair caKeyPair = certificates.generateKeyPair();
        ca = certificates.toX509Certificate(certificates.generateCaCertificate(caKeyPair));
        otherCa = certificates.toX509Certificate(certificates.generateCaCertificate(certificates.generateKeyPair()));
        final var nodeKey = certificates.generateNodeCertificate(caKeyPair, NODE);
        token = new SoftwareTokenProvider(PIN).withKey("node-key", nodeKey.v1(), certificates.toX509Certificate(nodeKey.v2()))
            .withTrustedCertificate("ca", ca)
            .withTrustedCertificate("other-ca", otherCa);
    }

    @Before
    public void registerToken() {
        Security.addProvider(token);
    }

    @After
    public void removeToken() {
        Security.removeProvider(token.getName());
    }

    @Test
    public void nodesAuthenticateEachOtherOnTheTransportLayer() throws Exception {
        final SslSettingsManager node = node(CertType.TRANSPORT, PIN, "ca");
        final SSLEngine server = node.sslContextHandler(CertType.TRANSPORT).orElseThrow().createSSLEngine();
        final SSLEngine client = node.sslContextHandler(CertType.TRANSPORT_CLIENT).orElseThrow().createSSLEngine();

        handshake(client, server);

        assertThat(client.getSession().getPeerPrincipal().getName(), is(NODE));
        assertThat(server.getSession().getPeerPrincipal().getName(), is(NODE));
    }

    @Test
    public void clientsTrustTheNodeOnTheHttpLayer() throws Exception {
        final SSLEngine server = node(CertType.HTTP, PIN, "ca").sslContextHandler(CertType.HTTP).orElseThrow().createSSLEngine();
        final SSLEngine client = clientTrusting(ca);

        handshake(client, server);

        assertThat(client.getSession().getPeerPrincipal().getName(), is(NODE));
    }

    @Test
    public void onlyTheCertificateOfTheTrustStoreAliasIsTrusted() {
        final SslSettingsManager node = node(CertType.TRANSPORT, PIN, "other-ca");
        final SSLEngine server = node.sslContextHandler(CertType.TRANSPORT).orElseThrow().createSSLEngine();
        final SSLEngine client = node.sslContextHandler(CertType.TRANSPORT_CLIENT).orElseThrow().createSSLEngine();

        final DecoderException e = assertThrows(DecoderException.class, () -> handshake(client, server));

        assertThat(e.getCause(), instanceOf(SSLHandshakeException.class));
    }

    @Test
    public void certificatesOfTheTokenAreReported() {
        final SslContextHandler handler = node(CertType.TRANSPORT, PIN, "ca").sslContextHandler(CertType.TRANSPORT).orElseThrow();

        assertThat(handler.keyMaterialCertificates().map(certificate -> certificate.subject()).toList(), is(List.of(NODE)));
        assertThat(handler.authorityCertificates().map(certificate -> certificate.x509Certificate()).toList(), is(List.of(ca)));
    }

    @Test
    public void nodeDoesNotStartWithAWrongPin() {
        final OpenSearchException e = assertThrows(OpenSearchException.class, () -> node(CertType.TRANSPORT, "not-the-pin-of-it", "ca"));

        assertThat(e.getMessage(), is("Failed to load keystore from the PKCS#11 token"));
    }

    private static SslSettingsManager node(final CertType certType, final String pin, final String trustStoreAlias) {
        final String prefix = certType.sslSettingPrefix();
        final MockSecureSettings secureSettings = new MockSecureSettings();
        secureSettings.setString(prefix + "keystore_password_secure", pin);
        secureSettings.setString(prefix + "truststore_password_secure", pin);
        final Settings settings = Settings.builder()
            .put(Environment.PATH_HOME_SETTING.getKey(), certificates.configRootFolder().toString())
            .put("client.type", "node")
            .put(SECURITY_SSL_HTTP_ENABLED, certType == CertType.HTTP)
            .put(SECURITY_SSL_TRANSPORT_ENABLED, certType == CertType.TRANSPORT)
            .put(prefix + "keystore_type", PemKeyReader.PKCS11)
            .put(prefix + "truststore_type", PemKeyReader.PKCS11)
            .put(prefix + "truststore_alias", trustStoreAlias)
            .setSecureSettings(secureSettings)
            .build();
        return new SslSettingsManager(TestEnvironment.newEnvironment(settings));
    }

    private static SSLEngine clientTrusting(final X509Certificate certificate) throws Exception {
        final TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(PemKeyReader.toTruststore("ca", new X509Certificate[] { certificate }));
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trustManagerFactory.getTrustManagers(), null);
        final SSLEngine client = context.createSSLEngine();
        client.setUseClientMode(true);
        return client;
    }

    /**
     * Passes the messages of the handshake between the two sides until none has anything left to say.
     */
    private static void handshake(final SSLEngine client, final SSLEngine server) {
        final EmbeddedChannel clientChannel = new EmbeddedChannel(new SslHandler(client));
        final EmbeddedChannel serverChannel = new EmbeddedChannel(new SslHandler(server));
        try {
            boolean passed = true;
            while (passed) {
                final boolean passedToServer = passMessages(clientChannel, serverChannel);
                final boolean passedToClient = passMessages(serverChannel, clientChannel);
                passed = passedToServer || passedToClient;
            }
        } finally {
            clientChannel.finishAndReleaseAll();
            serverChannel.finishAndReleaseAll();
        }
    }

    private static boolean passMessages(final EmbeddedChannel from, final EmbeddedChannel to) {
        boolean passed = false;
        for (Object message = from.readOutbound(); message != null; message = from.readOutbound()) {
            to.writeInbound(message);
            passed = true;
        }
        return passed;
    }
}
