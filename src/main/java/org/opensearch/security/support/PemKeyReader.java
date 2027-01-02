/*
 * Copyright 2015-2018 _floragunn_ GmbH
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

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

package org.opensearch.security.support;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collection;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.fips.FipsUnapprovedOperationError;
import org.bouncycastle.openssl.PEMException;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCSException;

import org.opensearch.OpenSearchException;
import org.opensearch.common.settings.Settings;
import org.opensearch.env.Environment;

import static org.opensearch.security.ssl.util.SSLConfigConstants.DEFAULT_STORE_TYPE;

public final class PemKeyReader {

    private static final Logger log = LogManager.getLogger(PemKeyReader.class);

    public static final String JKS = "JKS";
    public static final String JCEKS = "JCEKS";
    public static final String PKCS12 = "PKCS12";
    public static final String BCFKS = "BCFKS";
    public static final String PKCS11 = "PKCS11";

    public static PrivateKey toPrivateKey(File keyFile, String keyPassword) throws KeyException, IOException {
        if (keyFile == null) {
            return null;
        }
        try (InputStream in = new FileInputStream(keyFile)) {
            return toPrivateKey(in, keyPassword);
        }
    }

    public static PrivateKey toPrivateKey(InputStream in, String keyPassword) throws KeyException, IOException {
        if (in == null) {
            return null;
        }
        try (PEMParser parser = new PEMParser(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            Object obj = parser.readObject();
            if (obj == null) {
                throw new KeyException(
                    "could not find a PKCS #8 private key in input stream"
                        + " (see http://netty.io/wiki/sslcontextbuilder-and-private-key.html for more information)"
                );
            }
            PrivateKeyInfo pki;
            switch (obj) {
                case PKCS8EncryptedPrivateKeyInfo pkcs8EncryptedPrivateKeyInfo -> {
                    if (keyPassword == null) {
                        throw new KeyException("private key is encrypted but no password was provided");
                    }
                    try {
                        pki = pkcs8EncryptedPrivateKeyInfo.decryptPrivateKeyInfo(
                            new JceOpenSSLPKCS8DecryptorProviderBuilder().build(keyPassword.toCharArray())
                        );
                    } catch (PKCSException | OperatorCreationException e) {
                        throw new KeyException("Failed to decrypt private key", e);
                    } catch (FipsUnapprovedOperationError e) {
                        // As an Error this would bypass the callers' exception handling, and core's uncaught exception handler
                        // treats every Error as fatal, for example during a certificate reload.
                        throw new KeyException(
                            "BouncyCastle FIPS refused to decrypt the private key: "
                                + e.getMessage()
                                + ". In FIPS mode the password of an encrypted key needs at least 14 characters.",
                            e
                        );
                    }
                }
                case PrivateKeyInfo privateKeyInfo -> pki = privateKeyInfo;
                case PEMKeyPair pemKeyPair -> pki = pemKeyPair.getPrivateKeyInfo();
                default -> throw new KeyException("Unexpected PEM object type: " + obj.getClass().getName());
            }
            try {
                return new JcaPEMKeyConverter().getPrivateKey(pki);
            } catch (PEMException e) {
                throw new KeyException("Failed to convert private key", e);
            }
        }
    }

    public static X509Certificate loadCertificateFromFile(String file) throws Exception {
        if (file == null) {
            return null;
        }

        CertificateFactory fact = CertificateFactory.getInstance("X.509");
        try (FileInputStream is = new FileInputStream(file)) {
            return (X509Certificate) fact.generateCertificate(is);
        }
    }

    public static X509Certificate loadCertificateFromStream(InputStream in) throws Exception {
        if (in == null) {
            return null;
        }

        CertificateFactory fact = CertificateFactory.getInstance("X.509");
        return (X509Certificate) fact.generateCertificate(in);
    }

    /**
     * @param encodedCertificate the Base64 encoded DER certificate, with or without PEM header and footer
     * @throws CertificateException if the value is empty or not an X.509 certificate
     */
    public static X509Certificate loadCertificateFromBase64(String encodedCertificate) throws CertificateException {
        if (encodedCertificate == null || encodedCertificate.isBlank()) {
            throw new CertificateException("The certificate is empty.");
        }

        String base64Certificate = encodedCertificate.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "");
        byte[] der;
        try {
            der = Base64.getMimeDecoder().decode(base64Certificate);
        } catch (IllegalArgumentException e) {
            throw new CertificateException("The certificate is not valid Base64.", e);
        }

        CertificateFactory fact = CertificateFactory.getInstance("X.509");
        X509Certificate certificate = (X509Certificate) fact.generateCertificate(new ByteArrayInputStream(der));
        // BouncyCastle returns null for data that is not a certificate
        if (certificate == null) {
            throw new CertificateException("The data is not an X.509 certificate.");
        }
        return certificate;
    }

    public static KeyStore loadKeyStore(final String storePath, final String keyStorePassword, final String type) throws Exception {
        if (storePath == null && !PKCS11.equalsIgnoreCase(type)) {
            return null;
        }
        String storeType = extractStoreType(storePath, type);
        final char[] password = keyStorePassword == null ? null : keyStorePassword.toCharArray();
        final KeyStore store;
        // A token is loaded without a stream, which logs into it - for a file-based type the same call would create
        // an empty store, hence the file stream in the else branch.
        if (PKCS11.equalsIgnoreCase(storeType)) {
            try {
                store = KeyStoreFactory.getInstance(storeType);
                store.load(null, password);
            } catch (Exception e) {
                throw new OpenSearchException(
                    "Failed to initialize PKCS#11 keystore. Ensure a PKCS#11 provider is registered and configured "
                        + "(e.g. SunPKCS11, IBMPKCS11Impl, or your HSM vendor's provider).",
                    e
                );
            }
        } else {
            store = KeyStoreFactory.getInstance(storeType);
            try (final var in = new FileInputStream(storePath)) {
                store.load(in, password);
            }
        }
        return store;
    }

    public static PrivateKey loadKeyFromFile(String password, String keyFile) throws Exception {

        if (keyFile == null) {
            return null;
        }

        return PemKeyReader.toPrivateKey(new File(keyFile), password);
    }

    public static PrivateKey loadKeyFromStream(String password, InputStream in) throws Exception {

        if (in == null) {
            return null;
        }

        return PemKeyReader.toPrivateKey(in, password);
    }

    public static void checkPath(String keystoreFilePath, String fileNameLogOnly) {

        if (keystoreFilePath == null || keystoreFilePath.length() == 0) {
            throw new OpenSearchException("Empty file path for " + fileNameLogOnly);
        }

        if (Files.isDirectory(Paths.get(keystoreFilePath), LinkOption.NOFOLLOW_LINKS)) {
            throw new OpenSearchException("Is a directory: " + keystoreFilePath + " Expected a file for " + fileNameLogOnly);
        }

        if (!Files.isReadable(Paths.get(keystoreFilePath))) {
            throw new OpenSearchException(
                "Unable to read "
                    + keystoreFilePath
                    + " ("
                    + Paths.get(keystoreFilePath)
                    + "). Please make sure this files exists and is readable regarding to permissions. Property: "
                    + fileNameLogOnly
            );
        }
    }

    public static X509Certificate[] loadCertificatesFromFile(String file) throws Exception {
        if (file == null) {
            return null;
        }

        try (FileInputStream is = new FileInputStream(file)) {
            return loadCertificatesFromStream(is);
        }

    }

    public static X509Certificate[] loadCertificatesFromFile(File file) throws Exception {
        if (file == null) {
            return null;
        }

        try (FileInputStream is = new FileInputStream(file)) {
            return loadCertificatesFromStream(is);
        }

    }

    public static X509Certificate[] loadCertificatesFromStream(InputStream in) throws Exception {
        if (in == null) {
            return null;
        }

        CertificateFactory fact = CertificateFactory.getInstance("X.509");
        Collection<? extends Certificate> certs = fact.generateCertificates(in);
        X509Certificate[] x509Certs = new X509Certificate[certs.size()];
        int i = 0;
        for (Certificate cert : certs) {
            x509Certs[i++] = (X509Certificate) cert;
        }
        return x509Certs;

    }

    public static InputStream resolveStream(String propName, Settings settings) {
        final String content = settings.get(propName, null);

        if (content == null) {
            return null;
        }

        return new ByteArrayInputStream(content.getBytes(StandardCharsets.US_ASCII));
    }

    public static String resolve(String propName, Settings settings, Path configPath, boolean mustBeValid) {
        final String originalPath = settings.get(propName, null);
        return resolve(originalPath, propName, settings, configPath, mustBeValid);
    }

    public static String resolve(String originalPath, String propName, Settings settings, Path configPath, boolean mustBeValid) {
        log.debug("Path is is {}", originalPath);
        String path = originalPath;
        final Environment env = new Environment(settings, configPath);

        if (env != null && originalPath != null && originalPath.length() > 0) {
            path = env.configDir().resolve(originalPath).toAbsolutePath().toString();
            log.debug("Resolved {} to {} against {}", originalPath, path, env.configDir().toAbsolutePath().toString());
        }

        if (mustBeValid) {
            checkPath(path, propName);
        }

        if ("".equals(path)) {
            path = null;
        }

        return path;
    }

    public static KeyStore toTruststore(final String trustCertificatesAliasPrefix, final X509Certificate[] trustCertificates)
        throws Exception {

        if (trustCertificates == null) {
            return null;
        }

        KeyStore ks = newEmptyStore();

        if (trustCertificates != null && trustCertificates.length > 0) {
            for (int i = 0; i < trustCertificates.length; i++) {
                X509Certificate x509Certificate = trustCertificates[i];
                ks.setCertificateEntry(trustCertificatesAliasPrefix + "_" + i, x509Certificate);
            }
        }
        return ks;
    }

    public static KeyStore toKeystore(
        final String authenticationCertificateAlias,
        final char[] password,
        final X509Certificate authenticationCertificate[],
        final PrivateKey authenticationKey
    ) throws Exception {

        if (authenticationCertificateAlias != null && authenticationCertificate != null && authenticationKey != null) {
            KeyStore ks = newEmptyStore();
            ks.setKeyEntry(authenticationCertificateAlias, authenticationKey, password, authenticationCertificate);
            return ks;
        } else {
            return null;
        }

    }

    public static String extractStoreType(String storePath, String storeType) {
        var finalStoreType = Optional.ofNullable(storeType).orElseGet(() -> detectStoreType(storePath));
        var isFipsSupportedStoreType = Stream.of(PKCS11, BCFKS).anyMatch(it -> it.equalsIgnoreCase(finalStoreType));

        if (FipsMode.isEnabled() && !isFipsSupportedStoreType) {
            throw new IllegalArgumentException(
                finalStoreType.toUpperCase(Locale.ROOT) + " keystores / truststores are not supported in FIPS mode - use BCFKS or PKCS#11"
            );
        }
        return finalStoreType;
    }

    private static String detectStoreType(String path) {
        try (InputStream raw = new BufferedInputStream(new FileInputStream(path))) {
            raw.mark(32);
            byte[] magic = new byte[4];
            if (raw.read(magic) < 4) {
                throw new IllegalArgumentException("Cannot detect keystore type: file too short: " + path);
            }
            // JKS: 0xFEEDFEED
            if ((magic[0] & 0xFF) == 0xFE //
                && (magic[1] & 0xFF) == 0xED //
                && (magic[2] & 0xFF) == 0xFE //
                && (magic[3] & 0xFF) == 0xED //
            ) {
                return PemKeyReader.JKS;
            }
            // JCEKS: 0xCECECECE
            if ((magic[0] & 0xFF) == 0xCE //
                && (magic[1] & 0xFF) == 0xCE //
                && (magic[2] & 0xFF) == 0xCE //
                && (magic[3] & 0xFF) == 0xCE //
            ) {
                return PemKeyReader.JCEKS;
            }
            // ASN.1: distinguish BCFKS from PKCS12 by outer structure
            // PKCS12 (RFC 7292): outer SEQUENCE starts with INTEGER (version = 3)
            // BCFKS: outer SEQUENCE starts with SEQUENCE (encrypted content envelope)
            if ((magic[0] & 0xFF) == 0x30) {
                raw.reset();
                try (ASN1InputStream asn1In = new ASN1InputStream(raw)) {
                    ASN1Sequence outer = (ASN1Sequence) asn1In.readObject();
                    ASN1Encodable first = outer.getObjectAt(0);
                    if (first instanceof ASN1Integer) return PemKeyReader.PKCS12;
                    if (first instanceof ASN1Sequence) return PemKeyReader.BCFKS;
                } catch (Exception ignored) {}
            }
            throw new IllegalArgumentException("Cannot detect keystore type for: " + path + ". Specify explicitly with -kst/-tst.");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static KeyStore newEmptyStore() throws Exception {
        var ks = KeyStoreFactory.getInstance(DEFAULT_STORE_TYPE);
        ks.load(null, null);
        return ks;
    }

    private PemKeyReader() {}
}
