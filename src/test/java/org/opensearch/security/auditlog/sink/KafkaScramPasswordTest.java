/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auditlog.sink;

import org.apache.kafka.common.security.scram.internals.ScramFormatter;
import org.apache.kafka.common.security.scram.internals.ScramMechanism;
import org.junit.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * Derives the salted password that a Kafka client computes for a SCRAM login to the audit sink's broker. The client
 * uses the password as HMAC key, so in FIPS mode its length is bound by the HMAC key minimum (see the FIPS variant).
 */
public class KafkaScramPasswordTest {

    protected static final String EIGHT_BYTE_PASSWORD = "8-bytes!";
    protected static final String FOURTEEN_BYTE_PASSWORD = "14-bytes-long!";

    private static final byte[] SALT = new byte[16];
    private static final int ITERATIONS = 4096;
    private static final int SHA_512_LENGTH = 64;

    @Test
    public void saltedPasswordOfEightBytePassword() throws Exception {
        assertThat(saltedPassword(EIGHT_BYTE_PASSWORD).length, is(SHA_512_LENGTH));
    }

    @Test
    public void saltedPasswordOfFourteenBytePassword() throws Exception {
        assertThat(saltedPassword(FOURTEEN_BYTE_PASSWORD).length, is(SHA_512_LENGTH));
    }

    protected static byte[] saltedPassword(final String password) throws Exception {
        return new ScramFormatter(ScramMechanism.SCRAM_SHA_512).saltedPassword(password, SALT, ITERATIONS);
    }
}
