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

package org.opensearch.security.http;

import org.junit.Before;

import org.opensearch.test.framework.cluster.TestRestClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.opensearch.security.hash.HashingTests.generatePBKDF2Hash;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * FIPS variant of {@link PasswordVerificationThrottlingWithLdapTest}. The cluster checks passwords with PBKDF2 and rejects a
 * bcrypt hash at once, so the slow login would never hold the permit. Both users get a PBKDF2 hash instead, whose number of
 * iterations sets how long the check takes.
 */
public class PasswordVerificationThrottlingWithLdapFipsIT extends PasswordVerificationThrottlingWithLdapTest {

    @Before
    public void replaceBCryptHashes() {
        setHash(SLOW_USER.getName(), generatePBKDF2Hash(SLOW_PASSWORD, "SHA512", 5_000_000, 512));
        setHash(PROBE_USER.getName(), generatePBKDF2Hash(PROBE_PASSWORD, "SHA512", 1_000, 512));
    }

    private static void setHash(final String user, final String hash) {
        try (TestRestClient client = cluster.getAdminCertRestClient()) {
            assertThat(client.putJson("_plugins/_security/api/internalusers/" + user, String.format("{\"hash\": \"%s\"}", hash)), isOk());
        }
    }
}
