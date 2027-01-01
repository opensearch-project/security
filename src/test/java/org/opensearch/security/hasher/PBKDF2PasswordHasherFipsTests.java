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

package org.opensearch.security.hasher;

import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.core.rest.RestStatus;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

/**
 * FIPS variant of {@link PBKDF2PasswordHasherTests}. Adds the rejection of password material
 * below the FIPS 112-bit floor, which the BC FIPS provider enforces at the KDF level.
 */
public class PBKDF2PasswordHasherFipsTests extends PBKDF2PasswordHasherTests {

    private static final String PASSWORD_BELOW_FIPS_MINIMUM = "short";

    @Override
    protected String getPassword() {
        return "notarealpassword";
    }

    /**
     * Setting a password below the FIPS floor through the REST API is rejected as a bad request instead of throwing the
     * BouncyCastle error, which stopped the node.
     */
    @Test
    public void shouldRejectHashForPasswordBelowFipsMinimum() {
        final OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> passwordHasher.hash(PASSWORD_BELOW_FIPS_MINIMUM.toCharArray())
        );

        assertThat(exception.status(), is(RestStatus.BAD_REQUEST));
    }

    @Test
    public void shouldCleanupRejectedPasswordBelowFipsMinimum() {
        final char[] passwordAsChar = PASSWORD_BELOW_FIPS_MINIMUM.toCharArray();

        assertThrows(OpenSearchSecurityException.class, () -> passwordHasher.hash(passwordAsChar));

        assertThat(new String(passwordAsChar), is("\0".repeat(PASSWORD_BELOW_FIPS_MINIMUM.length())));
    }

    /**
     * A login attempt with a password below the FIPS floor fails like a wrong password instead of throwing the BouncyCastle
     * error into the authentication path.
     */
    @Test
    public void shouldFailCheckForPasswordBelowFipsMinimum() {
        final String hash = passwordHasher.hash(getPassword().toCharArray());
        assertThat(passwordHasher.check(PASSWORD_BELOW_FIPS_MINIMUM.toCharArray(), hash), is(false));
    }
}
