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

package org.opensearch.security.auth.http.saml;

import java.security.PrivateKey;
import java.util.Base64;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.ssl.CertificatesRule;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.Assert.assertThrows;

/**
 * The FIPS mode is passed explicitly, so both modes are covered whether or not the test JVM runs in FIPS mode.
 */
public class SamlSpKeysTest {

    private static final String PRIVATE_KEY_PATTERN = "-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----";

    @ClassRule
    public static final CertificatesRule certificatesRule = new CertificatesRule();

    private static PrivateKey signingKey;
    private static PrivateKey encryptionKey;

    @BeforeClass
    public static void generateKeys() throws Exception {
        signingKey = certificatesRule.generateKeyPair().getPrivate();
        encryptionKey = certificatesRule.generateKeyPair().getPrivate();
    }

    @Test
    public void noKeysOutsideFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(null, null), null, false);

        assertThat(keys.signingKey(), nullValue());
        assertThat(keys.decryptionKey(), nullValue());
    }

    @Test
    public void noKeysInFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(null, null), null, true);

        assertThat(keys.signingKey(), nullValue());
        assertThat(keys.decryptionKey(), nullValue());
    }

    @Test
    public void encryptionKeyAloneDecryptsWithoutSigningOutsideFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(null, encryptionKey), null, false);

        assertThat(keys.signingKey(), nullValue());
        assertThat(keys.decryptionKey().getEncoded(), equalTo(encryptionKey.getEncoded()));
    }

    @Test
    public void signatureKeyAlsoDecryptsOutsideFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(signingKey, null), null, false);

        assertThat(keys.signingKey().getEncoded(), equalTo(signingKey.getEncoded()));
        assertThat(keys.decryptionKey().getEncoded(), equalTo(signingKey.getEncoded()));
    }

    @Test
    public void encryptionKeyDecryptsOutsideFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(signingKey, encryptionKey), null, false);

        assertThat(keys.signingKey().getEncoded(), equalTo(signingKey.getEncoded()));
        assertThat(keys.decryptionKey().getEncoded(), equalTo(encryptionKey.getEncoded()));
    }

    @Test
    public void encryptionKeyDecryptsInFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(signingKey, encryptionKey), null, true);

        assertThat(keys.signingKey().getEncoded(), equalTo(signingKey.getEncoded()));
        assertThat(keys.decryptionKey().getEncoded(), equalTo(encryptionKey.getEncoded()));
    }

    @Test
    public void signatureKeyDoesNotDecryptInFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(signingKey, null), null, true);

        assertThat(keys.signingKey().getEncoded(), equalTo(signingKey.getEncoded()));
        assertThat(keys.decryptionKey(), nullValue());
    }

    @Test
    public void encryptionKeyAloneDecryptsWithoutSigningInFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(null, encryptionKey), null, true);

        assertThat(keys.signingKey(), nullValue());
        assertThat(keys.decryptionKey().getEncoded(), equalTo(encryptionKey.getEncoded()));
    }

    @Test
    public void sameKeyForSigningAndDecryptionIsRejectedInFipsMode() {
        IllegalArgumentException e = assertThrows(
            IllegalArgumentException.class,
            () -> SamlSpKeys.fromSettings(settings(signingKey, signingKey), null, true)
        );

        assertThat(e.getMessage(), containsString("name the same RSA key"));
    }

    @Test
    public void sameKeyForSigningAndDecryptionIsAcceptedOutsideFipsMode() throws Exception {
        SamlSpKeys keys = SamlSpKeys.fromSettings(settings(signingKey, signingKey), null, false);

        assertThat(keys.signingKey().getEncoded(), equalTo(signingKey.getEncoded()));
        assertThat(keys.decryptionKey().getEncoded(), equalTo(signingKey.getEncoded()));
    }

    @Test
    public void keyContentTakesPrecedenceOverFilePath() throws Exception {
        Settings settings = Settings.builder()
            .put(SamlSpKeys.ENCRYPTION_PRIVATE_KEY, pem(encryptionKey))
            .put(SamlSpKeys.ENCRYPTION_PRIVATE_KEY + "_filepath", "does-not-exist.pem")
            .build();

        SamlSpKeys keys = SamlSpKeys.fromSettings(settings, null, true);

        assertThat(keys.decryptionKey().getEncoded(), equalTo(encryptionKey.getEncoded()));
    }

    @Test
    public void namesTheSettingOfAnInvalidKey() {
        Settings settings = Settings.builder()
            .put(SamlSpKeys.ENCRYPTION_PRIVATE_KEY, String.format(PRIVATE_KEY_PATTERN, "bm90IGEga2V5"))
            .build();

        Exception e = assertThrows(Exception.class, () -> SamlSpKeys.fromSettings(settings, null, false));

        assertThat(e.getMessage(), equalTo("Invalid value for sp.encryption_private_key."));
    }

    private static Settings settings(PrivateKey signatureKey, PrivateKey encryptionKey) {
        Settings.Builder builder = Settings.builder();
        if (signatureKey != null) {
            builder.put(SamlSpKeys.SIGNATURE_PRIVATE_KEY, pem(signatureKey));
        }
        if (encryptionKey != null) {
            builder.put(SamlSpKeys.ENCRYPTION_PRIVATE_KEY, pem(encryptionKey));
        }
        return builder.build();
    }

    private static String pem(PrivateKey key) {
        return String.format(PRIVATE_KEY_PATTERN, Base64.getEncoder().encodeToString(key.getEncoded()));
    }
}
