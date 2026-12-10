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

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.io.StringWriter;
import java.security.KeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;

import com.carrotsearch.randomizedtesting.annotations.ThreadLeakFilters;
import org.apache.lucene.tests.util.LuceneTestCase;
import org.junit.Test;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;

import org.opensearch.test.BouncyCastleThreadFilter;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.opensearch.security.support.PemKeyReaderLegacyEncryptedKeyTest.CERTIFICATE;
import static org.opensearch.security.support.PemKeyReaderLegacyEncryptedKeyTest.GENERATED_KEY_PASSWORD;
import static org.opensearch.security.support.PemKeyReaderLegacyEncryptedKeyTest.PBES2_SHA1_AES256;
import static org.opensearch.security.support.PemKeyReaderLegacyEncryptedKeyTest.file;

/**
 * Reads PEM private keys in the formats {@link PemKeyReader#toPrivateKey} accepts, and rejects input that holds no usable key.
 */
@ThreadLeakFilters(filters = { BouncyCastleThreadFilter.class })
public class PemKeyReaderPrivateKeyTest extends LuceneTestCase {

    @Test
    public void readsUnencryptedPkcs8Key() throws Exception {
        final KeyPair keyPair = rsaKeyPair();

        final PrivateKey key = PemKeyReader.toPrivateKey(pem(new JcaPKCS8Generator(keyPair.getPrivate(), null)), null);

        assertThat(key.getEncoded(), equalTo(keyPair.getPrivate().getEncoded()));
    }

    @Test
    public void readsTraditionalRsaKey() throws Exception {
        final KeyPair keyPair = rsaKeyPair();

        // JcaPEMWriter writes an RSA private key as "BEGIN RSA PRIVATE KEY" (PKCS#1), which PEMParser reads as a key pair.
        final PrivateKey key = PemKeyReader.toPrivateKey(pem(keyPair.getPrivate()), null);

        assertThat(key.getEncoded(), equalTo(keyPair.getPrivate().getEncoded()));
    }

    @Test
    public void returnsNullWithoutInput() throws Exception {
        assertThat(PemKeyReader.toPrivateKey((File) null, null), nullValue());
        assertThat(PemKeyReader.toPrivateKey((InputStream) null, null), nullValue());
    }

    @Test
    public void rejectsInputWithoutPemObject() {
        final KeyException e = expectThrows(KeyException.class, () -> PemKeyReader.toPrivateKey(stream("no PEM content"), null));

        assertThat(e.getMessage(), containsString("could not find a PKCS #8 private key"));
    }

    @Test
    public void rejectsCertificate() {
        final KeyException e = expectThrows(KeyException.class, () -> PemKeyReader.toPrivateKey(file(CERTIFICATE), null));

        assertThat(e.getMessage(), containsString("Unexpected PEM object type"));
    }

    @Test
    public void rejectsEncryptedKeyWithoutPassword() {
        final KeyException e = expectThrows(KeyException.class, () -> PemKeyReader.toPrivateKey(file(PBES2_SHA1_AES256), null));

        assertThat(e.getMessage(), equalTo("private key is encrypted but no password was provided"));
    }

    @Test
    public void rejectsEncryptedKeyWithWrongPassword() {
        // At least 14 characters, so that in FIPS mode the password floor does not fail the decryption first.
        final String wrongPassword = "not-" + GENERATED_KEY_PASSWORD;

        final KeyException e = expectThrows(KeyException.class, () -> PemKeyReader.toPrivateKey(file(PBES2_SHA1_AES256), wrongPassword));

        assertThat(e.getMessage(), equalTo("Failed to decrypt private key"));
    }

    private static KeyPair rsaKeyPair() throws Exception {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static InputStream pem(final Object object) throws Exception {
        final StringWriter out = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
            writer.writeObject(object);
        }
        return stream(out.toString());
    }

    private static InputStream stream(final String content) {
        return new ByteArrayInputStream(content.getBytes(UTF_8));
    }
}
