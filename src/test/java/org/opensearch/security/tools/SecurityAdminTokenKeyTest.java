/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.tools;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.TrustManagerFactory;

import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.impl.bootstrap.HttpServer;
import org.apache.hc.core5.http.impl.bootstrap.ServerBootstrap;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.http.protocol.HttpCoreContext;
import org.apache.hc.core5.io.CloseMode;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.bouncycastle.cert.X509CertificateHolder;

import org.opensearch.common.collect.Tuple;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.ssl.CertificatesRule;
import org.opensearch.security.ssl.SoftwareTokenProvider;
import org.opensearch.security.support.PemKeyReader;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.opensearch.security.ssl.CertificatesUtils.writePemContent;
import static org.opensearch.security.ssl.util.SSLConfigConstants.DEFAULT_STORE_TYPE;
import static org.junit.Assert.assertThrows;

/**
 * {@code securityadmin.sh -kst PKCS11} connects with a key that stays on the token. The server demands a client
 * certificate and answers the whoami request with the name in it, which securityadmin prints.
 */
public class SecurityAdminTokenKeyTest {

    private static final String PIN = "pin-of-the-software-token";
    private static final String ADMIN = "CN=admin";
    private static final String OTHER = "CN=other";

    @ClassRule
    public static final CertificatesRule certificates = new CertificatesRule(false);

    private static X509Certificate ca;
    private static Path caFile;
    private static Tuple<PrivateKey, X509CertificateHolder> serverKey;
    private static Tuple<PrivateKey, X509CertificateHolder> adminKey;
    private static Tuple<PrivateKey, X509CertificateHolder> otherKey;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private PrintStream originalOut;
    private SoftwareTokenProvider token;
    private HttpServer server;

    @BeforeClass
    public static void createCertificates() throws Exception {
        final KeyPair caKeyPair = certificates.generateKeyPair();
        final X509CertificateHolder caHolder = certificates.generateCaCertificate(caKeyPair);
        ca = certificates.toX509Certificate(caHolder);
        caFile = certificates.configRootFolder().resolve("ca.pem");
        writePemContent(caFile, caHolder);
        serverKey = certificates.generateNodeCertificate(caKeyPair, "CN=server");
        adminKey = certificates.generateNodeCertificate(caKeyPair, ADMIN);
        otherKey = certificates.generateNodeCertificate(caKeyPair, OTHER);
    }

    @Before
    public void setUp() throws Exception {
        token = new SoftwareTokenProvider(PIN);
        Security.addProvider(token);
        server = startServer();
        originalOut = System.out;
        System.setOut(new PrintStream(out, true, UTF_8));
    }

    @After
    public void tearDown() {
        System.setOut(originalOut);
        server.close(CloseMode.IMMEDIATE);
        Security.removeProvider(token.getName());
    }

    @Test
    public void connectsWithTheKeyOfTheGivenAlias() throws Exception {
        addKeyToToken("admin-key", adminKey);
        addKeyToToken("other-key", otherKey);

        runSecurityAdmin("-ksalias", "admin-key", "-cacert", caFile.toString());
        assertConnectedAs(ADMIN);

        runSecurityAdmin("-ksalias", "other-key", "-cacert", caFile.toString());
        assertConnectedAs(OTHER);
    }

    @Test
    public void connectsWithTheOnlyKeyWithoutAlias() throws Exception {
        addKeyToToken("admin-key", adminKey);

        runSecurityAdmin("-cacert", caFile.toString());

        assertConnectedAs(ADMIN);
    }

    @Test
    public void trustsTheCertificatesOnTheToken() throws Exception {
        addKeyToToken("admin-key", adminKey);
        token.withTrustedCertificate("ca", ca);

        runSecurityAdmin("-tst", "PKCS11");

        assertConnectedAs(ADMIN);
    }

    @Test
    public void trustsTheCertificatesInATrustStoreFile() throws Exception {
        addKeyToToken("admin-key", adminKey);
        final String password = "password-of-the-trust-store";
        final Path trustStoreFile = certificates.configRootFolder().resolve("truststore");
        try (var stream = Files.newOutputStream(trustStoreFile)) {
            trustStoreWith(ca).store(stream, password.toCharArray());
        }

        runSecurityAdmin("-ts", trustStoreFile.toString(), "-tst", DEFAULT_STORE_TYPE, "-tspass", password);

        assertConnectedAs(ADMIN);
    }

    @Test
    public void rejectsAServerOfAnotherCa() throws Exception {
        addKeyToToken("admin-key", adminKey);
        final Path otherCaFile = certificates.configRootFolder().resolve("other-ca.pem");
        writePemContent(otherCaFile, certificates.generateCaCertificate(certificates.generateKeyPair()));

        assertThrows(SSLHandshakeException.class, () -> runSecurityAdmin("-cacert", otherCaFile.toString()));
    }

    private void addKeyToToken(final String alias, final Tuple<PrivateKey, X509CertificateHolder> key) throws Exception {
        token.withKey(alias, key.v1(), certificates.toX509Certificate(key.v2()));
    }

    private void runSecurityAdmin(final String... furtherOptions) throws Exception {
        out.reset();
        final List<String> options = new ArrayList<>(List.of("-kst", "PKCS11", "-kspass", PIN));
        options.addAll(List.of("-h", "localhost", "-p", String.valueOf(server.getLocalPort())));
        options.addAll(List.of(furtherOptions));
        SecurityAdmin.execute(options.toArray(new String[0]));
    }

    private void assertConnectedAs(final String subject) {
        assertThat(out.toString(UTF_8), containsString("Connected as \"" + subject + "\""));
    }

    private static HttpServer startServer() throws Exception {
        final HttpServer server = ServerBootstrap.bootstrap()
            .setLocalAddress(InetAddress.getByName("localhost"))
            .setSslContext(serverContext())
            .setSslSetupHandler(parameters -> parameters.setNeedClientAuth(true))
            .setRequestRouter((route, routeContext) -> (request, response, context) -> {
                final String dn = ((HttpCoreContext) context).getSSLSession().getPeerPrincipal().getName();
                // Not an admin, so securityadmin stops after this request.
                final String answer = DefaultObjectMapper.objectMapper()
                    .createObjectNode()
                    .put("dn", dn)
                    .put("is_admin", false)
                    .put("is_node_certificate_request", false)
                    .toString();
                response.setEntity(new StringEntity(answer, ContentType.APPLICATION_JSON));
            })
            .create();
        server.start();
        return server;
    }

    private static SSLContext serverContext() throws Exception {
        final char[] password = "password-of-the-server-key".toCharArray();
        final KeyStore keyStore = PemKeyReader.toKeystore(
            "server",
            password,
            new X509Certificate[] { certificates.toX509Certificate(serverKey.v2()) },
            serverKey.v1()
        );
        final KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, password);
        final TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStoreWith(ca));
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagerFactory.getKeyManagers(), trustManagerFactory.getTrustManagers(), null);
        return context;
    }

    private static KeyStore trustStoreWith(final X509Certificate certificate) throws Exception {
        final KeyStore trustStore = KeyStore.getInstance(DEFAULT_STORE_TYPE);
        trustStore.load(null, null);
        trustStore.setCertificateEntry("ca", certificate);
        return trustStore;
    }
}
