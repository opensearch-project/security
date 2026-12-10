/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auditlog.sink;

import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

/**
 * In approved-only mode BCJSSE does not offer ChaCha20-Poly1305: a client restricted to it fails before the handshake
 * with "No usable cipher suites enabled", and the producer hands the message to the fallback once max.block.ms is up.
 */
public class KafkaSinkTlsFipsTests extends KafkaSinkTlsTest {

    @Override
    @Test
    public void auditMessageOverChaCha20Poly1305CipherSuite() throws Exception {
        final String topic = newTopic(TLS);
        final Map<String, String> producerProperties = new HashMap<>(chaCha20Poly1305Only());
        // The producer retries until max.block.ms, so a short limit keeps the test fast.
        producerProperties.put("max.block.ms", "2000");

        assertAuditMessageHandedToFallback(sinkSettings(TLS, topic, false, producerProperties));
    }
}
