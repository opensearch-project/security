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

import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.interfaces.RSAKey;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.common.Nullable;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.support.PemKeyReader;

/**
 * The private keys of the service provider.
 * <p>
 * {@code sp.signature_private_key} signs AuthnRequest and LogoutRequest messages, {@code sp.encryption_private_key} decrypts
 * encrypted assertions and NameIDs. Without {@code sp.encryption_private_key}, the signature key decrypts as well. FIPS mode
 * does not allow one RSA key to both sign and decrypt (SP 800-56B), so there the signature key never decrypts, and both
 * settings must name different keys.
 *
 * @param signingKey the key that signs requests, or null if requests are not signed
 * @param decryptionKey the key that decrypts assertions and NameIDs, or null if encrypted content cannot be accepted
 */
record SamlSpKeys(@Nullable PrivateKey signingKey, @Nullable PrivateKey decryptionKey) {

    private static final Logger log = LogManager.getLogger(SamlSpKeys.class);

    static final String SIGNATURE_PRIVATE_KEY = "sp.signature_private_key";
    static final String ENCRYPTION_PRIVATE_KEY = "sp.encryption_private_key";

    /**
     * @param settings the {@code config} section of the SAML auth domain
     * @param fipsMode whether the node runs in FIPS mode
     */
    static SamlSpKeys fromSettings(Settings settings, Path configPath, boolean fipsMode) throws Exception {
        PrivateKey signingKey = loadKey(SIGNATURE_PRIVATE_KEY, settings, configPath);
        PrivateKey encryptionKey = loadKey(ENCRYPTION_PRIVATE_KEY, settings, configPath);

        if (!fipsMode) {
            PrivateKey decryptionKey = encryptionKey != null ? encryptionKey : signingKey;
            return new SamlSpKeys(signingKey, decryptionKey);
        }

        if (encryptionKey == null) {
            if (signingKey != null) {
                log.warn(
                    "{} does not decrypt assertions in FIPS mode. Set {} if the IdP encrypts assertions or NameIDs.",
                    SIGNATURE_PRIVATE_KEY,
                    ENCRYPTION_PRIVATE_KEY
                );
            }
            return new SamlSpKeys(signingKey, null);
        }
        if (signingKey == null) {
            return new SamlSpKeys(null, encryptionKey);
        }
        if (isSameRsaKey(signingKey, encryptionKey)) {
            throw new IllegalArgumentException(
                SIGNATURE_PRIVATE_KEY
                    + " and "
                    + ENCRYPTION_PRIVATE_KEY
                    + " name the same RSA key, which FIPS mode does not allow to both sign and decrypt. Use a separate key pair for each."
            );
        }
        return new SamlSpKeys(signingKey, encryptionKey);
    }

    /**
     * Both keys must not be null. Keys of other types than RSA are never the same RSA key.
     */
    private static boolean isSameRsaKey(PrivateKey signingKey, PrivateKey encryptionKey) {
        if (signingKey instanceof RSAKey signingRsaKey && encryptionKey instanceof RSAKey encryptionRsaKey) {
            return signingRsaKey.getModulus().equals(encryptionRsaKey.getModulus());
        }
        return false;
    }

    /**
     * Loads the key from the PEM content in {@code <name>}. Only if {@code <name>} is not set, the key is read from the file
     * {@code <name>_filepath}. Either is decrypted with {@code <name>_password} if that is set.
     *
     * @return the key, or null if neither setting is present
     */
    private static PrivateKey loadKey(String name, Settings settings, Path configPath) throws Exception {
        String filePathSetting = name + "_filepath";
        String password = settings.get(name + "_password");
        try {
            if (settings.hasValue(name)) {
                return PemKeyReader.loadKeyFromStream(password, PemKeyReader.resolveStream(name, settings));
            }
            if (settings.hasValue(filePathSetting)) {
                return PemKeyReader.loadKeyFromFile(password, PemKeyReader.resolve(filePathSetting, settings, configPath, false));
            }
            return null;
        } catch (Exception e) {
            throw new Exception("Invalid value for " + name + ".", e);
        }
    }
}
