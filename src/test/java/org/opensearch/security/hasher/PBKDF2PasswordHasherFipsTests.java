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

import org.apache.lucene.tests.util.LuceneTestCase;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * FIPS variant of {@link PBKDF2PasswordHasherTests}. In approved-only mode BouncyCastle FIPS refuses to derive a PBKDF2 key from a
 * password below 112 bits (14 characters), so the shared tests and their 12-character password do not apply here.
 */
public class PBKDF2PasswordHasherFipsTests extends LuceneTestCase {

    private static final String PASSWORD = "notarealpassword";
    private static final String WRONG_PASSWORD = "notarealpassword-wrong";

    private PasswordHasher passwordHasher;

    @Before
    public void setup() {
        passwordHasher = new PBKDF2PasswordHasher(
            PasswordHasherFactory.PBKDF2_FUNCTION.getDefault(Settings.EMPTY),
            PasswordHasherFactory.PBKDF2_ITERATIONS.getDefault(Settings.EMPTY),
            PasswordHasherFactory.PBKDF2_LENGTH.getDefault(Settings.EMPTY)
        );
    }

    @Test
    public void shouldMatchOnlyTheHashedPassword() {
        final String hash = passwordHasher.hash(PASSWORD.toCharArray());

        assertThat(passwordHasher.check(PASSWORD.toCharArray(), hash), is(true));
        assertThat(passwordHasher.check(WRONG_PASSWORD.toCharArray(), hash), is(false));
    }

    /**
     * A login attempt with a password below the FIPS minimum fails like a wrong password instead of throwing the BouncyCastle
     * error into the authentication path, where it stopped the node.
     */
    @Test
    public void shouldFailCheckForPasswordBelowFipsMinimum() {
        final String hash = passwordHasher.hash(PASSWORD.toCharArray());

        assertThat(passwordHasher.check("short".toCharArray(), hash), is(false));
    }
}
