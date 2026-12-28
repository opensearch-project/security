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

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.junit.Test;

import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.test.MockLogAppender;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * FIPS variant of {@link HTTPSamlAuthenticatorTest}. In FIPS mode the signature key does not decrypt assertions, and an
 * encrypted signature key has to use PBES2 with a password of 14 characters or more.
 */
public class HTTPSamlAuthenticatorFipsTests extends HTTPSamlAuthenticatorTest {

    /** The spock key of the baseline, encrypted with PBES2 (PBKDF2 with HMAC-SHA256, AES-256-CBC) instead of PBES1. */
    private static final String PBES2_SPOCK_KEY = "saml/spock-pbes2.key";

    @Override
    @Test
    public void decryptAssertionsTest() throws Exception {
        // The IdP encrypts to another key than the signature key: BC FIPS would refuse to sign the next AuthnRequest with
        // a key that the IdP encrypted to in the same JVM. The missing key is reported before any decryption.
        mockSamlIdpServer.setSpSignatureCertificate(spSigningCertificate);
        mockSamlIdpServer.setSpEncryptionCertificate(spEncryptionCertificate);

        try (MockLogAppender appender = MockLogAppender.createForLoggers(LogManager.getLogger(AuthTokenProcessorHandler.class))) {
            appender.addExpectation(
                new MockLogAppender.SeenEventExpectation(
                    "missing decryption key",
                    AuthTokenProcessorHandler.class.getName(),
                    Level.WARN,
                    "*No private key to decrypt the assertion is configured. Set sp.encryption_private_key."
                )
            );

            SecurityResponse response = logInWithEncryptedAssertion(spSigningPrivateKey);

            assertThat(response.getStatus(), is(401));
            appender.assertAllExpectationsMatched();
        }
    }

    @Override
    @Test
    public void basicLogoutTestEncryptedKey() throws Exception {
        logOutWithEncryptedSpockKey(FileHelper.loadFile(PBES2_SPOCK_KEY), "changeit-changeit");
    }
}
