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

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

import org.ldaptive.ssl.CredentialConfig;
import org.ldaptive.ssl.HostnameVerifierConfig;
import org.ldaptive.ssl.SSLContextInitializer;

/**
 * Turns off JNDI's LDAPS hostname check (endpoint identification) for the connections of one LDAP auth domain, for
 * {@code verify_hostnames: false} and {@code trust_all: true}. The certificate chain is still checked.
 *
 * <p>JNDI asks the TLS provider to check the hostname of every LDAPS connection, unless the JVM-wide system property
 * {@code com.sun.jndi.ldap.object.disableEndpointIdentification} is set when the first LDAP connection is made. The
 * provider wraps a plain {@link X509TrustManager} and does that check itself. An {@link X509ExtendedTrustManager} it
 * uses unwrapped, and leaves the check to it. This holds for SunJSSE and for BCJSSE. The SSL context of the domain therefore gets an
 * {@link X509ExtendedTrustManager} that checks the chain like {@link X509TrustManager#checkServerTrusted} and ignores
 * the endpoint identification algorithm of the socket.
 *
 * <p>The wrap has to happen when the SSL context is created: ldaptive 1.2.3 combines all configured trust managers into
 * one {@code AggregateTrustManager}. That class implements only the plain {@link X509TrustManager} and calls only its
 * methods on each trust manager, so an extended trust manager passed through {@code SslConfig#setTrustManagers} would
 * lose its extended methods.
 */
public final class NoEndpointIdentificationCredentialConfig implements CredentialConfig {

    private final CredentialConfig delegate;

    public NoEndpointIdentificationCredentialConfig(CredentialConfig delegate) {
        this.delegate = delegate;
    }

    @Override
    public SSLContextInitializer createSSLContextInitializer() throws GeneralSecurityException {
        return new Initializer(delegate.createSSLContextInitializer());
    }

    @Override
    public String toString() {
        return getClass().getSimpleName() + "[" + delegate + "]";
    }

    /** Same as ldaptive's {@code AbstractSSLContextInitializer#initSSLContext}, but with {@link ChainOnlyTrustManager}s. */
    static final class Initializer implements SSLContextInitializer {

        private final SSLContextInitializer delegate;

        Initializer(SSLContextInitializer delegate) {
            this.delegate = delegate;
        }

        @Override
        public SSLContext initSSLContext(String protocol) throws GeneralSecurityException {
            SSLContext context = SSLContext.getInstance(protocol);
            context.init(getKeyManagers(), getTrustManagers(), null);
            return context;
        }

        @Override
        public TrustManager[] getTrustManagers() throws GeneralSecurityException {
            TrustManager[] trustManagers = delegate.getTrustManagers();
            if (trustManagers == null) {
                // SSLContext#init would fall back to the default trust managers, which check the hostname
                TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                factory.init((KeyStore) null);
                trustManagers = factory.getTrustManagers();
            }
            return Arrays.stream(trustManagers)
                .map(tm -> tm instanceof X509TrustManager x509 ? new ChainOnlyTrustManager(x509) : tm)
                .toArray(TrustManager[]::new);
        }

        @Override
        public void setTrustManagers(TrustManager... managers) {
            delegate.setTrustManagers(managers);
        }

        @Override
        public HostnameVerifierConfig getHostnameVerifierConfig() {
            return delegate.getHostnameVerifierConfig();
        }

        @Override
        public void setHostnameVerifierConfig(HostnameVerifierConfig config) {
            delegate.setHostnameVerifierConfig(config);
        }

        @Override
        public KeyManager[] getKeyManagers() throws GeneralSecurityException {
            return delegate.getKeyManagers();
        }
    }

    /**
     * Checks the chain with the plain {@link X509TrustManager} methods of the delegate, which skip the endpoint
     * identification that the socket or engine asks for.
     */
    static final class ChainOnlyTrustManager extends X509ExtendedTrustManager {

        private final X509TrustManager delegate;

        ChainOnlyTrustManager(X509TrustManager delegate) {
            this.delegate = delegate;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            delegate.checkServerTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            delegate.checkServerTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            delegate.checkServerTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            delegate.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            delegate.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            delegate.checkClientTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return delegate.getAcceptedIssuers();
        }

        @Override
        public String toString() {
            return getClass().getSimpleName() + "[" + delegate + "]";
        }
    }
}
