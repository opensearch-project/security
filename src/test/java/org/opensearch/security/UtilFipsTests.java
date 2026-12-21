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

package org.opensearch.security;

import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.hasher.PasswordHasherFactory;
import org.opensearch.security.support.SecurityUtils;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

/**
 * FIPS variant of {@link UtilTests}. The baseline substitutes a three-character default into an
 * {@code ${envbc...}} placeholder and hashes it. Under FIPS that is not an inapplicable case but
 * a defined failure, so it is asserted rather than skipped: BC FIPS refuses key material below
 * the 112-bit floor.
 */
public class UtilFipsTests extends UtilTests {

    private static final Settings PBKDF2_SETTINGS = Settings.builder()
        .put(PasswordHasherFactory.ALGORITHM.getKey(), PasswordHasherFactory.PBKDF2)
        .build();

    /**
     * Loading the security configuration resolves {@code ${envbc...}} placeholders. A short value must fail with an exception
     * that the configuration loader catches, not with the BouncyCastle error, which stopped the node.
     */
    @Override
    @Test
    public void testEnvReplacePBKDF2() {
        final OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> SecurityUtils.replaceEnvVars("${envbc.MYENV:-tTt}", PBKDF2_SETTINGS)
        );

        assertThat(exception.status(), is(RestStatus.BAD_REQUEST));
        assertThat(exception.getMessage(), containsString("password must be at least 112 bits"));
    }

    @Test
    public void testEnvReplacePBKDF2WithPasswordAtFipsMinimum() {
        final String password = "notarealpasswd";
        final PasswordHasher passwordHasher = PasswordHasherFactory.createPasswordHasher(PBKDF2_SETTINGS);

        final String hash = SecurityUtils.replaceEnvVars("${envbc.MYENV:-" + password + "}", PBKDF2_SETTINGS);

        assertThat(passwordHasher.check(password.toCharArray(), hash), is(true));
    }
}
