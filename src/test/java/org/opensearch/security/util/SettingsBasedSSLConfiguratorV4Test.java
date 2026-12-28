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

package org.opensearch.security.util;

import java.io.Closeable;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Map;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import org.apache.http.HttpConnectionFactory;
import org.apache.http.HttpException;
import org.apache.http.HttpRequest;
import org.apache.http.HttpResponse;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.config.ConnectionConfig;
import org.apache.http.config.MessageConstraints;
import org.apache.http.entity.ContentLengthStrategy;
import org.apache.http.impl.ConnSupport;
import org.apache.http.impl.DefaultBHttpServerConnection;
import org.apache.http.impl.bootstrap.HttpServer;
import org.apache.http.impl.bootstrap.SSLServerSetupHandler;
import org.apache.http.impl.bootstrap.ServerBootstrap;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.io.HttpMessageParserFactory;
import org.apache.http.io.HttpMessageWriterFactory;
import org.apache.http.protocol.HttpContext;
import org.apache.http.protocol.HttpRequestHandler;
import org.apache.http.ssl.PrivateKeyDetails;
import org.apache.http.ssl.PrivateKeyStrategy;
import org.apache.http.ssl.SSLContextBuilder;
import org.apache.http.ssl.SSLContexts;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.ExpectedException;

import org.opensearch.common.settings.MockSecureSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.ssl.util.SSLConfigConstants;
import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.security.test.helper.network.SocketUtils;
import org.opensearch.security.util.SettingsBasedSSLConfiguratorV4.SSLConfig;

import static org.hamcrest.CoreMatchers.either;
import static org.hamcrest.CoreMatchers.instanceOf;
import static org.opensearch.security.ssl.SecureSSLSettings.SSLSetting.SECURITY_SSL_TRANSPORT_TRUSTSTORE_PASSWORD;

public class SettingsBasedSSLConfiguratorV4Test {

    @Rule
    public ExpectedException thrown = ExpectedException.none();

    @Test
    public void testPemTrust() throws Exception {

        try (
            TestServer testServer = new TestServer("sslConfigurator/pem/truststore", "sslConfigurator/pem/node1-keystore", "secret", false)
        ) {
            Path rootCaPemPath = FileHelper.getAbsoluteFilePathFromClassPath("sslConfigurator/pem/root-ca.pem");

            Assert.assertTrue(rootCaPemPath.toFile().exists());

            Settings settings = Settings.builder()
                .put("prefix.pemtrustedcas_filepath", rootCaPemPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("path.home", rootCaPemPath.getParent().toString())
                .build();
            Path configPath = rootCaPemPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    // Success
                }
            }

        }
    }

    @Test
    public void connectsToTls13OnlyServerByDefault() throws Exception {
        try (
            TestServer testServer = new TestServer(
                "sslConfigurator/pem/truststore",
                "sslConfigurator/pem/node1-keystore",
                "secret",
                false,
                "TLSv1.3"
            )
        ) {
            Path rootCaPemPath = FileHelper.getAbsoluteFilePathFromClassPath("sslConfigurator/pem/root-ca.pem");
            Settings settings = Settings.builder()
                .put("prefix.pemtrustedcas_filepath", rootCaPemPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("path.home", rootCaPemPath.getParent().toString())
                .build();

            SSLConfig sslConfig = new SettingsBasedSSLConfiguratorV4(settings, rootCaPemPath.getParent(), "prefix").buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build();
                CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))
            ) {
                // Success
            }
        }
    }

    @Test
    public void testPemWrongTrust() throws Exception {

        try (
            TestServer testServer = new TestServer("sslConfigurator/pem/truststore", "sslConfigurator/pem/node1-keystore", "secret", false)
        ) {
            Path rootCaPemPath = FileHelper.getAbsoluteFilePathFromClassPath("sslConfigurator/pem/other-root-ca.pem");

            Settings settings = Settings.builder()
                .put("prefix.pemtrustedcas_filepath", rootCaPemPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("path.home", rootCaPemPath.getParent().toString())
                .build();
            Path configPath = rootCaPemPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                thrown.expect(getWrongTrustExceptionClass());

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    Assert.fail("Connection should have failed due to wrong trust");
                }
            }

        }
    }

    protected Class<? extends Throwable> getWrongTrustExceptionClass() {
        return SSLHandshakeException.class;
    }

    @Test
    public void testPemClientAuth() throws Exception {

        try (
            TestServer testServer = new TestServer("sslConfigurator/pem/truststore", "sslConfigurator/pem/node1-keystore", "secret", true)
        ) {
            Path rootCaPemPath = FileHelper.getAbsoluteFilePathFromClassPath("sslConfigurator/pem/root-ca.pem");

            Settings settings = Settings.builder()
                .put("prefix.pemtrustedcas_filepath", rootCaPemPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("path.home", rootCaPemPath.getParent().toString())
                .put("prefix.enable_ssl_client_auth", "true")
                .put("prefix.pemcert_filepath", "kirk.pem")
                .put("prefix.pemkey_filepath", "kirk.key")
                .put("prefix.pemkey_password", "notarealpassword")
                .build();
            Path configPath = rootCaPemPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    // Success
                }
            }

        }
    }

    @Test
    public void testPemClientAuthFailure() throws Exception {

        try (
            TestServer testServer = new TestServer("sslConfigurator/pem/truststore", "sslConfigurator/pem/node1-keystore", "secret", true)
        ) {
            Path rootCaPemPath = FileHelper.getAbsoluteFilePathFromClassPath("sslConfigurator/pem/root-ca.pem");

            Settings settings = Settings.builder()
                .put("prefix.pemtrustedcas_filepath", rootCaPemPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("path.home", rootCaPemPath.getParent().toString())
                .put("prefix.enable_ssl_client_auth", "true")
                .put("prefix.pemcert_filepath", "wrong-kirk.pem")
                .put("prefix.pemkey_filepath", "wrong-kirk.key")
                .put("prefix.pemkey_password", "notarealpassword")
                .build();
            Path configPath = rootCaPemPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                // Due to some race condition in Java's internal network stack, this can be one
                // of the following exceptions

                thrown.expect(
                    either(instanceOf(SocketException.class)).or(instanceOf(SSLHandshakeException.class)).or(instanceOf(SSLException.class)) // Java
                                                                                                                                             // 11:
                                                                                                                                             // javax.net.ssl.SSLException:
                                                                                                                                             // readHandshakeRecord
                );

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    Assert.fail("Connection should have failed due to wrong client cert");
                }
            }
        }
    }

    @Test
    public void testPemHostnameVerificationFailure() throws Exception {

        try (
            TestServer testServer = new TestServer(
                "sslConfigurator/pem/truststore",
                "sslConfigurator/pem/node-wrong-hostname-keystore",
                "secret",
                false
            )
        ) {
            Path rootCaPemPath = FileHelper.getAbsoluteFilePathFromClassPath("sslConfigurator/pem/root-ca.pem");

            Settings settings = Settings.builder()
                .put("prefix.pemtrustedcas_filepath", rootCaPemPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("prefix.verify_hostnames", "true")
                .put("path.home", rootCaPemPath.getParent().toString())
                .build();
            Path configPath = rootCaPemPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                thrown.expect(SSLPeerUnverifiedException.class);

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    Assert.fail("Connection should have failed due to wrong hostname");
                }
            }
        }
    }

    @Test
    public void testPemHostnameVerificationOff() throws Exception {

        try (
            TestServer testServer = new TestServer(
                "sslConfigurator/pem/truststore",
                "sslConfigurator/pem/node-wrong-hostname-keystore",
                "secret",
                false
            )
        ) {
            Path rootCaPemPath = FileHelper.getAbsoluteFilePathFromClassPath("sslConfigurator/pem/root-ca.pem");

            Settings settings = Settings.builder()
                .put("prefix.pemtrustedcas_filepath", rootCaPemPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("prefix.verify_hostnames", "false")
                .put("path.home", rootCaPemPath.getParent().toString())
                .build();
            Path configPath = rootCaPemPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    // Success
                }
            }
        }
    }

    @Test
    public void testJksTrust() throws Exception {

        try (
            TestServer testServer = new TestServer("sslConfigurator/jks/truststore", "sslConfigurator/jks/node1-keystore", "secret", false)
        ) {
            Path rootCaJksPath = FileHelper.resolveStore("sslConfigurator/jks/truststore").path();

            MockSecureSettings mockSecureSettings = new MockSecureSettings();
            mockSecureSettings.setString(SECURITY_SSL_TRANSPORT_TRUSTSTORE_PASSWORD.propertyName, "secret");
            Settings settings = Settings.builder()
                .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, rootCaJksPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("path.home", rootCaJksPath.getParent().toString())
                .setSecureSettings(mockSecureSettings)
                .build();
            Path configPath = rootCaJksPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    // Success
                }
            }

        }
    }

    @Test
    public void testJksWrongTrust() throws Exception {

        try (
            TestServer testServer = new TestServer("sslConfigurator/jks/truststore", "sslConfigurator/jks/node1-keystore", "secret", false)
        ) {
            Path rootCaJksPath = FileHelper.resolveStore("sslConfigurator/jks/other-root-ca").path();

            MockSecureSettings mockSecureSettings = new MockSecureSettings();
            mockSecureSettings.setString(SECURITY_SSL_TRANSPORT_TRUSTSTORE_PASSWORD.propertyName, "secret");
            Settings settings = Settings.builder()
                .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, rootCaJksPath.getFileName().toString())
                .put("prefix.enable_ssl", "true")
                .put("path.home", rootCaJksPath.getParent().toString())
                .setSecureSettings(mockSecureSettings)
                .build();
            Path configPath = rootCaJksPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                thrown.expect(getWrongTrustExceptionClass());

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    Assert.fail("Connection should have failed due to wrong trust");
                }
            }
        }
    }

    @Test
    public void testTrustAll() throws Exception {
        try (
            TestServer testServer = new TestServer("sslConfigurator/jks/truststore", "sslConfigurator/jks/node1-keystore", "secret", false)
        ) {
            Path rootCaJksPath = FileHelper.resolveStore("sslConfigurator/jks/other-root-ca").path();

            Settings settings = Settings.builder()
                .put("prefix.enable_ssl", "true")
                .put("prefix.trust_all", "true")
                .put("path.home", rootCaJksPath.getParent().toString())
                .build();
            Path configPath = rootCaJksPath.getParent();

            SettingsBasedSSLConfiguratorV4 sbsc = new SettingsBasedSSLConfiguratorV4(settings, configPath, "prefix");

            SSLConfig sslConfig = sbsc.buildSSLConfig();

            try (
                CloseableHttpClient httpClient = HttpClients.custom().setSSLSocketFactory(sslConfig.toSSLConnectionSocketFactory()).build()
            ) {

                try (CloseableHttpResponse response = httpClient.execute(new HttpGet(testServer.getUri()))) {
                    // Success
                }
            }
        }
    }

    static class TestServer implements Closeable {
        private HttpServer httpServer;
        private int port;

        /**
         * @param enabledProtocols the TLS protocols the server accepts, or none for the defaults of the JSSE provider
         */
        TestServer(String trustStore, String keyStore, String password, boolean clientAuth, String... enabledProtocols) throws IOException {
            this.createHttpServer(trustStore, keyStore, password, clientAuth, enabledProtocols);
        }

        String getUri() {
            return "https://localhost:" + port + "/test";
        }

        private void createHttpServer(String trustStore, String keyStore, String password, boolean clientAuth, String... enabledProtocols)
            throws IOException {
            this.port = SocketUtils.findAvailableTcpPort();

            ServerBootstrap serverBootstrap = ServerBootstrap.bootstrap()
                .setListenerPort(port)
                .registerHandler("test", new HttpRequestHandler() {

                    @Override
                    public void handle(HttpRequest request, HttpResponse response, HttpContext context) throws HttpException, IOException {

                    }
                });

            serverBootstrap = serverBootstrap.setSslContext(createSSLContext(trustStore, keyStore, password))
                .setSslSetupHandler(new SSLServerSetupHandler() {

                    @Override
                    public void initialize(SSLServerSocket socket) throws SSLException {
                        if (clientAuth) {
                            socket.setNeedClientAuth(true);
                        }
                        if (enabledProtocols.length > 0) {
                            socket.setEnabledProtocols(enabledProtocols);
                        }
                    }
                })
                .setConnectionFactory(new HttpConnectionFactory<DefaultBHttpServerConnection>() {

                    private ConnectionConfig cconfig = ConnectionConfig.DEFAULT;

                    @Override
                    public DefaultBHttpServerConnection createConnection(final Socket socket) throws IOException {
                        final SSLTestHttpServerConnection conn = new SSLTestHttpServerConnection(
                            this.cconfig.getBufferSize(),
                            this.cconfig.getFragmentSizeHint(),
                            ConnSupport.createDecoder(this.cconfig),
                            ConnSupport.createEncoder(this.cconfig),
                            this.cconfig.getMessageConstraints(),
                            null,
                            null,
                            null,
                            null
                        );
                        conn.bind(socket);
                        return conn;
                    }
                });

            this.httpServer = serverBootstrap.create();

            httpServer.start();
        }

        @Override
        public void close() throws IOException {
            if (this.httpServer != null) {
                this.httpServer.shutdown(0, null);
            }
        }

        private SSLContext createSSLContext(String trustStorePath, String keyStorePath, String password) {

            try {
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                var typedTrustStore = FileHelper.resolveStore(trustStorePath);
                KeyStore trustStore = KeyStore.getInstance(typedTrustStore.type());
                InputStream trustStream = new FileInputStream(typedTrustStore.path().toFile());
                trustStore.load(trustStream, password.toCharArray());
                tmf.init(trustStore);

                KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                var typedKeyStore = FileHelper.resolveStore(keyStorePath);
                KeyStore keyStore = KeyStore.getInstance(typedKeyStore.type());

                InputStream keyStream = new FileInputStream(typedKeyStore.path().toFile());

                keyStore.load(keyStream, password.toCharArray());
                kmf.init(keyStore, password.toCharArray());

                SSLContextBuilder sslContextBuilder = SSLContexts.custom();

                sslContextBuilder.loadTrustMaterial(trustStore, null);

                sslContextBuilder.loadKeyMaterial(keyStore, password.toCharArray(), new PrivateKeyStrategy() {

                    @Override
                    public String chooseAlias(Map<String, PrivateKeyDetails> aliases, Socket socket) {
                        return "node1";
                    }
                });

                return sslContextBuilder.build();
            } catch (GeneralSecurityException | IOException e) {
                throw new RuntimeException(e);
            }
        }

        static class SSLTestHttpServerConnection extends DefaultBHttpServerConnection {
            public SSLTestHttpServerConnection(
                final int buffersize,
                final int fragmentSizeHint,
                final CharsetDecoder chardecoder,
                final CharsetEncoder charencoder,
                final MessageConstraints constraints,
                final ContentLengthStrategy incomingContentStrategy,
                final ContentLengthStrategy outgoingContentStrategy,
                final HttpMessageParserFactory<HttpRequest> requestParserFactory,
                final HttpMessageWriterFactory<HttpResponse> responseWriterFactory
            ) {
                super(
                    buffersize,
                    fragmentSizeHint,
                    chardecoder,
                    charencoder,
                    constraints,
                    incomingContentStrategy,
                    outgoingContentStrategy,
                    requestParserFactory,
                    responseWriterFactory
                );
            }

            public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
                return ((SSLSocket) getSocket()).getSession().getPeerCertificates();
            }
        }
    }
}
