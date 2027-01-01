/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.ssl;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyStoreSpi;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Stands in for SunPKCS11 with a token: it offers a {@code PKCS11} key store that needs a PIN and has no file. As on a
 * token, the private keys cannot be exported, so only this provider can sign with them.
 */
public final class SoftwareTokenProvider extends Provider {

    private static final String KEY_STORE_TYPE = "PKCS11";
    private static final String SIGNATURE_ALGORITHM = "RSASSA-PSS";

    private final String pin;
    private final Map<String, TokenKey> keys = new LinkedHashMap<>();
    private final Map<String, X509Certificate> certificates = new LinkedHashMap<>();

    public SoftwareTokenProvider(final String pin) {
        super("SoftwareToken", "1.0", "PKCS#11 token in memory, for tests");
        this.pin = pin;
        putService(new TokenService(this, "KeyStore", KEY_STORE_TYPE));
        putService(new TokenService(this, "Signature", SIGNATURE_ALGORITHM));
    }

    public SoftwareTokenProvider withKey(final String alias, final PrivateKey key, final X509Certificate certificate) {
        keys.put(alias, new TokenKey(key, ((RSAPublicKey) certificate.getPublicKey()).getModulus()));
        certificates.put(alias, certificate);
        return this;
    }

    public SoftwareTokenProvider withTrustedCertificate(final String alias, final X509Certificate certificate) {
        certificates.put(alias, certificate);
        return this;
    }

    private final class TokenService extends Service {

        TokenService(final Provider provider, final String type, final String algorithm) {
            super(provider, type, algorithm, SoftwareTokenProvider.class.getName(), List.of(), Map.of());
        }

        @Override
        public Object newInstance(final Object constructorParameter) throws NoSuchAlgorithmException {
            return KEY_STORE_TYPE.equals(getAlgorithm()) ? new TokenKeyStore() : new TokenSignature();
        }

        @Override
        public boolean supportsParameter(final Object parameter) {
            return parameter instanceof TokenKey;
        }
    }

    /**
     * Like a key of SunPKCS11 it tells its size, but has no encoding.
     */
    private static final class TokenKey implements PrivateKey, RSAKey {

        private final transient PrivateKey keyOnToken;
        private final BigInteger modulus;

        TokenKey(final PrivateKey keyOnToken, final BigInteger modulus) {
            this.keyOnToken = keyOnToken;
            this.modulus = modulus;
        }

        @Override
        public BigInteger getModulus() {
            return modulus;
        }

        @Override
        public String getAlgorithm() {
            return "RSA";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }

    private static final class TokenSignature extends SignatureSpi {

        private final Signature signature;

        TokenSignature() throws NoSuchAlgorithmException {
            signature = Signature.getInstance(SIGNATURE_ALGORITHM);
        }

        @Override
        protected void engineInitSign(final PrivateKey privateKey) throws InvalidKeyException {
            if (!(privateKey instanceof TokenKey)) {
                throw new InvalidKeyException("Not a key of this token.");
            }
            signature.initSign(((TokenKey) privateKey).keyOnToken);
        }

        @Override
        protected void engineInitVerify(final PublicKey publicKey) throws InvalidKeyException {
            throw new InvalidKeyException("The token only signs.");
        }

        @Override
        protected void engineSetParameter(final AlgorithmParameterSpec params) throws InvalidAlgorithmParameterException {
            signature.setParameter(params);
        }

        @Override
        protected void engineUpdate(final byte b) throws SignatureException {
            signature.update(b);
        }

        @Override
        protected void engineUpdate(final byte[] b, final int off, final int len) throws SignatureException {
            signature.update(b, off, len);
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            return signature.sign();
        }

        @Override
        protected boolean engineVerify(final byte[] sigBytes) {
            throw new UnsupportedOperationException();
        }

        @Override
        @Deprecated
        protected void engineSetParameter(final String param, final Object value) {
            throw new UnsupportedOperationException();
        }

        @Override
        @Deprecated
        protected Object engineGetParameter(final String param) {
            throw new UnsupportedOperationException();
        }
    }

    private final class TokenKeyStore extends KeyStoreSpi {

        @Override
        public void engineLoad(final InputStream stream, final char[] password) throws IOException {
            if (stream != null) {
                throw new IOException("A token has no file.");
            }
            if (!Arrays.equals(pin.toCharArray(), password)) {
                throw new IOException("Wrong PIN.");
            }
        }

        @Override
        public Key engineGetKey(final String alias, final char[] password) {
            return keys.get(alias);
        }

        @Override
        public Certificate[] engineGetCertificateChain(final String alias) {
            return keys.containsKey(alias) ? new Certificate[] { certificates.get(alias) } : null;
        }

        @Override
        public Certificate engineGetCertificate(final String alias) {
            return certificates.get(alias);
        }

        @Override
        public Date engineGetCreationDate(final String alias) {
            return null;
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(certificates.keySet());
        }

        @Override
        public boolean engineContainsAlias(final String alias) {
            return certificates.containsKey(alias);
        }

        @Override
        public int engineSize() {
            return certificates.size();
        }

        @Override
        public boolean engineIsKeyEntry(final String alias) {
            return keys.containsKey(alias);
        }

        @Override
        public boolean engineIsCertificateEntry(final String alias) {
            return certificates.containsKey(alias) && !keys.containsKey(alias);
        }

        @Override
        public String engineGetCertificateAlias(final Certificate certificate) {
            return certificates.entrySet()
                .stream()
                .filter(entry -> entry.getValue().equals(certificate))
                .map(Map.Entry::getKey)
                .findFirst()
                .orElse(null);
        }

        @Override
        public void engineSetKeyEntry(final String alias, final Key key, final char[] password, final Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetKeyEntry(final String alias, final byte[] key, final Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetCertificateEntry(final String alias, final Certificate certificate) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineDeleteEntry(final String alias) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineStore(final OutputStream stream, final char[] password) {
            throw new UnsupportedOperationException();
        }
    }
}
