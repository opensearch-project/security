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

package org.opensearch.security.auditlog.sink;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.auditlog.helper.MockAuditMessageFactory;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.test.helper.file.FileHelper;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;

/**
 * Sends audit messages through {@link KafkaSink} to brokers that only accept TLS. The stores are resolved per mode
 * ({@link FileHelper#resolveStore}), so the same test runs on JKS stores and the default providers outside FIPS mode
 * and on BCFKS stores and BC FIPS in approved-only mode.
 */
public class KafkaSinkTlsTest {

    protected static final String CHACHA20_POLY1305_CIPHER_SUITE = "TLS_CHACHA20_POLY1305_SHA256";

    @ClassRule
    public static final KafkaBrokerRule TLS = KafkaBrokerRule.tls("none");

    @ClassRule
    public static final KafkaBrokerRule MUTUAL_TLS = KafkaBrokerRule.tls("required");

    @Test
    public void storesAuditMessageOverTls() throws Exception {
        assertAuditMessageArrives(TLS, false);
    }

    @Test
    public void storesAuditMessageOverMutualTls() throws Exception {
        assertAuditMessageArrives(MUTUAL_TLS, true);
    }

    @Test
    public void rejectsAuditMessageWithoutClientCertificateWhenBrokerRequiresOne() throws Exception {
        final String topic = newTopic(MUTUAL_TLS);

        assertAuditMessageHandedToFallback(sinkSettings(MUTUAL_TLS, topic, false, Map.of()));
    }

    /**
     * ChaCha20-Poly1305 is not FIPS-approved. Outside FIPS mode the JDK negotiates it; the FIPS variant expects the
     * sink to refuse it, so this test also shows that the refusal there comes from the cipher suite alone.
     */
    @Test
    public void auditMessageOverChaCha20Poly1305CipherSuite() throws Exception {
        final String topic = newTopic(TLS);
        final Settings settings = sinkSettings(TLS, topic, false, chaCha20Poly1305Only());

        final KafkaSink sink = new KafkaSink("kafka", settings, "plugins.security.audit.config", null);
        try {
            assertThat(sink.doStore(validAuditMessage()), is(true));
            assertThat(TLS.awaitRecords(topic, 1), hasSize(1));
        } finally {
            sink.close();
        }
    }

    protected static Map<String, String> chaCha20Poly1305Only() {
        return Map.of("ssl.enabled.protocols", "TLSv1.3", "ssl.cipher.suites", CHACHA20_POLY1305_CIPHER_SUITE);
    }

    protected static String newTopic(final KafkaBrokerRule broker) throws Exception {
        final String topic = "audit-" + UUID.randomUUID();
        broker.createTopic(topic);
        return topic;
    }

    protected static AuditMessage validAuditMessage() {
        return MockAuditMessageFactory.validAuditMessage(AuditCategory.MISSING_PRIVILEGES);
    }

    /** Stores one message through a sink built from {@code settings} and expects the broker to refuse it. */
    protected static void assertAuditMessageHandedToFallback(final Settings settings) throws Exception {
        final CountDownLatch fallbackReceived = new CountDownLatch(1);
        final KafkaSink sink = new KafkaSink(
            "kafka",
            settings,
            "plugins.security.audit.config",
            new CountingFallbackSink(fallbackReceived)
        );
        try {
            assertThat(sink.doStore(validAuditMessage()), is(true));
            assertThat(fallbackReceived.await(30, TimeUnit.SECONDS), is(true));
        } finally {
            sink.close();
        }
    }

    /**
     * The sink settings that reach {@code broker}, derived from its client properties: the sink maps {@code _} in its
     * setting keys back to {@code .} for the producer.
     */
    protected static Settings sinkSettings(
        final KafkaBrokerRule broker,
        final String topic,
        final boolean withClientCertificate,
        final Map<String, String> extraProducerProperties
    ) {
        final String prefix = "plugins.security.audit.config.";
        final Settings.Builder builder = Settings.builder()
            .put("path.home", ".")
            .put("plugins.security.audit.type", "kafka")
            .put(prefix + "topic_name", topic)
            .put(prefix + "client_id", "opensearch_cluster_1")
            // Without it the producer waits up to 60 seconds for metadata it can never get from a refusing broker.
            .put(prefix + "max_block_ms", "10000");
        broker.clientProperties(withClientCertificate).forEach((key, value) -> builder.put(prefix + key.replace('.', '_'), value));
        extraProducerProperties.forEach((key, value) -> builder.put(prefix + key.replace('.', '_'), value));
        return builder.build();
    }

    private static void assertAuditMessageArrives(final KafkaBrokerRule broker, final boolean withClientCertificate) throws Exception {
        final String topic = newTopic(broker);
        final Settings settings = sinkSettings(broker, topic, withClientCertificate, Map.of());

        final AuditLogSink sink = new SinkProvider(settings, null, null, null, null).getDefaultSink();
        try {
            assertThat(sink, instanceOf(KafkaSink.class));
            assertThat(sink.doStore(validAuditMessage()), is(true));
            assertThat(broker.awaitRecords(topic, 1), hasSize(1));
        } finally {
            sink.close();
        }
    }

    /** Counts down when {@link KafkaSink} hands a message to its fallback because the broker refused it. */
    private static final class CountingFallbackSink extends AuditLogSink {
        private final CountDownLatch received;

        CountingFallbackSink(final CountDownLatch received) {
            super("fallback", Settings.EMPTY, null, null);
            this.received = received;
        }

        @Override
        protected boolean doStore(final AuditMessage msg) {
            received.countDown();
            return true;
        }
    }
}
