/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auditlog.sink;

import org.junit.Test;
import org.bouncycastle.crypto.IllegalKeyException;

import static org.junit.Assert.assertThrows;

/**
 * In approved-only mode BC FIPS rejects HMAC keys below 112 bits, so a SCRAM password needs at least 14 bytes.
 */
public class KafkaScramPasswordFipsTests extends KafkaScramPasswordTest {

    @Override
    @Test
    public void saltedPasswordOfEightBytePassword() {
        assertThrows(IllegalKeyException.class, () -> saltedPassword(EIGHT_BYTE_PASSWORD));
    }
}
