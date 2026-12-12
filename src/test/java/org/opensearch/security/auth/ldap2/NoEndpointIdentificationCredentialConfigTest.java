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

package org.opensearch.security.auth.ldap2;

import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

import org.junit.Test;

import org.opensearch.security.auth.ldap2.NoEndpointIdentificationCredentialConfig.ChainOnlyTrustManager;
import org.opensearch.security.auth.ldap2.NoEndpointIdentificationCredentialConfig.Initializer;
import org.opensearch.security.ssl.util.SSLConfigConstants;
import org.opensearch.security.support.PemKeyReader;
import org.opensearch.security.test.helper.file.FileHelper;

import org.ldaptive.ssl.AllowAnyHostnameVerifier;
import org.ldaptive.ssl.HostnameVerifierConfig;
import org.ldaptive.ssl.SSLContextInitializer;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.arrayContaining;
import static org.hamcrest.Matchers.emptyArray;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.Assert.assertThrows;

/**
 * {@link ChainOnlyTrustManager} checks the certificate chain but not the hostname the socket or engine asks for, and
 * {@link Initializer} gives the SSL context only such trust managers.
 *
 * <p>The chain is the {@code node-0} chain of the LDAP test certificates, which names {@code localhost}. The socket and
 * engine ask for {@code LDAPS} endpoint identification of a different host.
 */
public class NoEndpointIdentificationCredentialConfigTest {

    // ECDHE: BCJSSE in FIPS mode rejects the RSA key exchange; a client certificate is named by its key type
    private static final String SERVER_AUTH_TYPE = "ECDHE_RSA";
    private static final String CLIENT_AUTH_TYPE = "RSA";
    private static final String HOST_NOT_IN_CERTIFICATE = "not-in-certificate.example";

    @Test
    public void chainOnly_serverChecks_acceptTrustedChain_andSkipEndpointIdentification() throws Exception {
        X509ExtendedTrustManager delegate = trustManager(trustedStore());
        ChainOnlyTrustManager trustManager = new ChainOnlyTrustManager(delegate);
        X509Certificate[] chain = node0Chain();
        SSLEngine engine = ldapsEngine();

        // the delegate itself would check the endpoint identification the engine asks for
        assertThrows(CertificateException.class, () -> delegate.checkServerTrusted(chain, SERVER_AUTH_TYPE, engine));

        trustManager.checkServerTrusted(chain, SERVER_AUTH_TYPE);
        trustManager.checkServerTrusted(chain, SERVER_AUTH_TYPE, engine);
        try (SSLSocket socket = ldapsSocket()) {
            trustManager.checkServerTrusted(chain, SERVER_AUTH_TYPE, socket);
        }
    }

    @Test
    public void chainOnly_serverChecks_rejectChainOfUntrustedCa() throws Exception {
        ChainOnlyTrustManager trustManager = new ChainOnlyTrustManager(trustManager(otherCaStore()));
        X509Certificate[] chain = node0Chain();

        assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(chain, SERVER_AUTH_TYPE));
        assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(chain, SERVER_AUTH_TYPE, ldapsEngine()));
        try (SSLSocket socket = ldapsSocket()) {
            assertThrows(CertificateException.class, () -> trustManager.checkServerTrusted(chain, SERVER_AUTH_TYPE, socket));
        }
    }

    @Test
    public void chainOnly_clientChecks_acceptTrustedChain_andRejectChainOfUntrustedCa() throws Exception {
        ChainOnlyTrustManager trusting = new ChainOnlyTrustManager(trustManager(trustedStore()));
        ChainOnlyTrustManager distrusting = new ChainOnlyTrustManager(trustManager(otherCaStore()));
        X509Certificate[] chain = node0Chain();
        SSLEngine engine = ldapsEngine();

        try (SSLSocket socket = ldapsSocket()) {
            trusting.checkClientTrusted(chain, CLIENT_AUTH_TYPE);
            trusting.checkClientTrusted(chain, CLIENT_AUTH_TYPE, socket);
            trusting.checkClientTrusted(chain, CLIENT_AUTH_TYPE, engine);

            assertThrows(CertificateException.class, () -> distrusting.checkClientTrusted(chain, CLIENT_AUTH_TYPE));
            assertThrows(CertificateException.class, () -> distrusting.checkClientTrusted(chain, CLIENT_AUTH_TYPE, socket));
            assertThrows(CertificateException.class, () -> distrusting.checkClientTrusted(chain, CLIENT_AUTH_TYPE, engine));
        }
    }

    @Test
    public void chainOnly_acceptedIssuers_areThoseOfTheDelegate() throws Exception {
        X509TrustManager delegate = trustManager(trustedStore());

        ChainOnlyTrustManager trustManager = new ChainOnlyTrustManager(delegate);

        assertThat(trustManager.getAcceptedIssuers(), is(not(emptyArray())));
        assertThat(trustManager.getAcceptedIssuers(), arrayContaining(delegate.getAcceptedIssuers()));
        assertThat(trustManager.toString(), is("ChainOnlyTrustManager[" + delegate + "]"));
    }

    @Test
    public void initializer_wrapsEveryX509TrustManager_andKeepsOtherTrustManagers() throws Exception {
        X509TrustManager x509 = trustManager(trustedStore());
        TrustManager other = new TrustManager() {
        };
        FakeInitializer delegate = new FakeInitializer();
        delegate.trustManagers = new TrustManager[] { x509, other };

        TrustManager[] trustManagers = new Initializer(delegate).getTrustManagers();

        assertThat(trustManagers.length, is(2));
        assertThat(trustManagers[0], instanceOf(ChainOnlyTrustManager.class));
        assertThat(((ChainOnlyTrustManager) trustManagers[0]).getAcceptedIssuers(), arrayContaining(x509.getAcceptedIssuers()));
        assertThat(trustManagers[1], sameInstance(other));
    }

    @Test
    public void initializer_withoutTrustManagers_wrapsTheDefaultTrustManagers() throws Exception {
        FakeInitializer delegate = new FakeInitializer();
        delegate.trustManagers = null;

        TrustManager[] trustManagers = new Initializer(delegate).getTrustManagers();

        assertThat(trustManagers, is(not(emptyArray())));
        assertThat(
            Arrays.stream(trustManagers).filter(tm -> tm instanceof X509TrustManager).toList(),
            everyItem(instanceOf(ChainOnlyTrustManager.class))
        );
    }

    @Test
    public void initializer_passesKeyManagersAndConfigurationThrough() throws Exception {
        FakeInitializer delegate = new FakeInitializer();
        Initializer initializer = new Initializer(delegate);
        HostnameVerifierConfig hostnameVerifierConfig = new HostnameVerifierConfig(
            new AllowAnyHostnameVerifier(),
            new String[] { HOST_NOT_IN_CERTIFICATE }
        );
        TrustManager[] configured = new TrustManager[] { trustManager(trustedStore()) };

        initializer.setHostnameVerifierConfig(hostnameVerifierConfig);
        initializer.setTrustManagers(configured);

        assertThat(initializer.getHostnameVerifierConfig(), sameInstance(hostnameVerifierConfig));
        assertThat(delegate.configuredTrustManagers, sameInstance(configured));
        assertThat(initializer.getKeyManagers(), sameInstance(delegate.keyManagers));
    }

    private static X509Certificate[] node0Chain() throws Exception {
        KeyStore keyStore = FileHelper.getKeystoreFromClassPath("ldap/node-0-keystore", SSLConfigConstants.DEFAULT_STORE_PASSWORD);
        return Arrays.stream(keyStore.getCertificateChain("node-0")).map(X509Certificate.class::cast).toArray(X509Certificate[]::new);
    }

    private static KeyStore trustedStore() throws Exception {
        return FileHelper.getKeystoreFromClassPath("ldap/truststore", SSLConfigConstants.DEFAULT_STORE_PASSWORD);
    }

    private static KeyStore otherCaStore() throws Exception {
        X509Certificate[] otherCa = PemKeyReader.loadCertificatesFromFile(
            FileHelper.getAbsoluteFilePathFromClassPath("ssl/root-ca-other.pem").toFile()
        );
        return PemKeyReader.toTruststore("other", otherCa);
    }

    private static X509ExtendedTrustManager trustManager(KeyStore trustStore) throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(trustStore);
        return Arrays.stream(factory.getTrustManagers())
            .filter(X509ExtendedTrustManager.class::isInstance)
            .map(X509ExtendedTrustManager.class::cast)
            .findFirst()
            .orElseThrow();
    }

    /** Engine for {@link #HOST_NOT_IN_CERTIFICATE} that asks for LDAPS endpoint identification, as JNDI does. */
    private static SSLEngine ldapsEngine() throws Exception {
        SSLEngine engine = SSLContext.getDefault().createSSLEngine(HOST_NOT_IN_CERTIFICATE, 636);
        engine.setUseClientMode(true);
        engine.setSSLParameters(withLdapsEndpointIdentification(engine.getSSLParameters()));
        return engine;
    }

    /** Unconnected socket that asks for LDAPS endpoint identification, as JNDI does. */
    private static SSLSocket ldapsSocket() throws Exception {
        SSLSocket socket = (SSLSocket) SSLContext.getDefault().getSocketFactory().createSocket();
        socket.setSSLParameters(withLdapsEndpointIdentification(socket.getSSLParameters()));
        return socket;
    }

    private static SSLParameters withLdapsEndpointIdentification(SSLParameters parameters) {
        parameters.setEndpointIdentificationAlgorithm("LDAPS");
        return parameters;
    }

    /** Records what {@link Initializer} passes through, and hands out fixed trust and key managers. */
    private static final class FakeInitializer implements SSLContextInitializer {

        private TrustManager[] trustManagers = new TrustManager[0];
        private final KeyManager[] keyManagers = new KeyManager[0];
        private TrustManager[] configuredTrustManagers;
        private HostnameVerifierConfig hostnameVerifierConfig;

        @Override
        public SSLContext initSSLContext(String protocol) {
            throw new UnsupportedOperationException("Initializer creates the SSL context itself.");
        }

        @Override
        public TrustManager[] getTrustManagers() {
            return trustManagers;
        }

        @Override
        public void setTrustManagers(TrustManager... managers) {
            configuredTrustManagers = managers;
        }

        @Override
        public HostnameVerifierConfig getHostnameVerifierConfig() {
            return hostnameVerifierConfig;
        }

        @Override
        public void setHostnameVerifierConfig(HostnameVerifierConfig config) {
            hostnameVerifierConfig = config;
        }

        @Override
        public KeyManager[] getKeyManagers() {
            return keyManagers;
        }
    }
}
