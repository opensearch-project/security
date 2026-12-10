/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auditlog.sink;

import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.test.helper.file.FileHelper;

/**
 * In approved-only mode BCJSSE does not offer ChaCha20-Poly1305: a client restricted to it fails before the handshake
 * with "No usable cipher suites enabled", and the producer hands the message to the fallback once max.block.ms is up. The sink
 * also refuses a JKS store, which the Kafka client would otherwise load through the JDK's SUN provider.
 */
public class KafkaSinkTlsFipsTests extends KafkaSinkTlsTest {

    @Override
    @Test
    public void auditMessageOverChaCha20Poly1305CipherSuite() throws Exception {
        final String topic = newTopic(TLS);
        final Settings.Builder settings = sinkSettings(TLS, topic);
        putTrustStore(settings, TLS.trustStore());
        restrictToChaCha20Poly1305(settings);
        // The producer retries until max.block.ms, so a short limit keeps the test fast.
        settings.put(SINK_PREFIX + "max_block_ms", "2000");

        assertAuditMessageHandedToFallback(settings.build());
    }

    @Test
    public void rejectsJksTrustStore() throws Exception {
        final String topic = newTopic(TLS);
        final Settings.Builder settings = sinkSettings(TLS, topic);
        putTrustStore(settings, FileHelper.getAbsoluteFilePathFromClassPath("truststore.jks"));

        assertSinkRejectsSettings(settings.build());
    }
}
