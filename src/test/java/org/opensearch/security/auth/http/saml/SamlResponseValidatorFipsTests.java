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

import org.junit.Test;

import org.opensaml.xmlsec.encryption.support.EncryptionConstants;
import org.opensaml.xmlsec.signature.support.SignatureConstants;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.Assert.assertThrows;

/**
 * FIPS variant of {@link SamlResponseValidatorTest}. BC FIPS refuses RSA-1_5 encryption and RSA-SHA1 signing, so not
 * even the IdP of the test can use them. {@link #refusesRsa15KeyTransportInFipsMode()} covers that the validator refuses such an assertion.
 */
public class SamlResponseValidatorFipsTests extends SamlResponseValidatorTest {

    @Override
    @Test
    public void decryptsAssertionEncryptedWithRsa15ForBackwardsCompatibility() {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15;

        Throwable e = assertThrows(Throwable.class, response::build);
        assertThat(e.toString(), containsString("RSA PKCS1.5 encryption disallowed"));
    }

    @Override
    @Test
    public void acceptsRsaSha1SignatureForBackwardsCompatibility() {
        TestResponse response = new TestResponse();
        response.signatureAlgorithm = SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1;

        Throwable e = assertThrows(Throwable.class, response::build);
        assertThat(e.toString(), containsString("SHA-1 is not approved for signature generation"));
    }
}
