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

package org.opensearch.test.framework.certificate;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;

import static org.opensearch.security.ssl.util.SSLConfigConstants.DEFAULT_STORE_TYPE;

/**
 * Key and trust manager factories for TLS clients and servers in integration tests, built from certificates of {@link TestCertificates}.
 * The stores behind them have the type the node uses by default ({@code DEFAULT_STORE_TYPE}: BCFKS in FIPS mode, PKCS12 otherwise), and
 * the factories use the default algorithms, so callers do not choose a store type or a provider by FIPS mode.
 */
public final class TestKeyStores {

    private TestKeyStores() {}

    /**
     * Creates a key manager factory for an existing private key and its certificate chain.
     *
     * @param key the private key
     * @param chain the certificate chain of the key, starting with its own certificate
     */
    public static KeyManagerFactory createKeyManagerFactory(PrivateKey key, X509Certificate... chain) throws Exception {
        final KeyStore keyStore = createEmptyKeyStore();
        keyStore.setKeyEntry("key", key, null, chain);
        final KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, null);
        return keyManagerFactory;
    }

    /**
     * Creates a trust manager factory that trusts the given certificates, for example the root CA of the test certificates.
     *
     * @param trustedCertificates the certificates to trust
     */
    public static TrustManagerFactory createTrustManagerFactory(X509Certificate... trustedCertificates) throws Exception {
        final KeyStore trustStore = createEmptyKeyStore();
        for (int i = 0; i < trustedCertificates.length; i++) {
            trustStore.setCertificateEntry("trusted-" + i, trustedCertificates[i]);
        }
        final TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);
        return trustManagerFactory;
    }

    private static KeyStore createEmptyKeyStore() throws GeneralSecurityException, IOException {
        final KeyStore keyStore = KeyStore.getInstance(DEFAULT_STORE_TYPE);
        keyStore.load(null, null);
        return keyStore;
    }
}
