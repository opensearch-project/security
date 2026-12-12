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

import java.nio.file.Path;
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
import org.opensearch.security.test.helper.file.FileHelper.TypedStore;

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
    protected static final String SINK_PREFIX = "plugins.security.audit.config.";

    @ClassRule
    public static final KafkaBrokerRule TLS = KafkaBrokerRule.tls("none");

    @ClassRule
    public static final KafkaBrokerRule MUTUAL_TLS = KafkaBrokerRule.tls("required");

    // At least 14 characters: in FIPS mode the Kafka client uses the SCRAM password as an HMAC key of at least 112 bits.
    protected static final String SCRAM_USER = "audit";
    protected static final String SCRAM_PASSWORD = "audit-scram-password";

    @ClassRule
    public static final KafkaBrokerRule SCRAM = KafkaBrokerRule.scram(SCRAM_USER, SCRAM_PASSWORD);

    @Test
    public void storesAuditMessageOverTls() throws Exception {
        final String topic = newTopic(TLS);
        final Settings.Builder settings = sinkSettings(TLS, topic);
        putTrustStore(settings, TLS.trustStore());

        assertAuditMessageArrives(TLS, topic, settings.build());
    }

    @Test
    public void storesAuditMessageOverMutualTls() throws Exception {
        final String topic = newTopic(MUTUAL_TLS);
        final Settings.Builder settings = sinkSettings(MUTUAL_TLS, topic);
        putTrustStore(settings, MUTUAL_TLS.trustStore());
        putKeyStore(settings, MUTUAL_TLS.clientKeyStore());

        assertAuditMessageArrives(MUTUAL_TLS, topic, settings.build());
    }

    @Test
    public void rejectsAuditMessageWithoutClientCertificateWhenBrokerRequiresOne() throws Exception {
        final String topic = newTopic(MUTUAL_TLS);
        final Settings.Builder settings = sinkSettings(MUTUAL_TLS, topic);
        putTrustStore(settings, MUTUAL_TLS.trustStore());

        assertAuditMessageHandedToFallback(settings.build());
    }

    @Test
    public void storesAuditMessageOverScram() throws Exception {
        final String topic = newTopic(SCRAM);
        final Settings.Builder settings = sinkSettings(SCRAM, topic);
        putTrustStore(settings, SCRAM.trustStore());
        putScramLogin(settings, SCRAM_PASSWORD);

        assertAuditMessageArrives(SCRAM, topic, settings.build());
    }

    @Test
    public void rejectsAuditMessageWithWrongScramPassword() throws Exception {
        final String topic = newTopic(SCRAM);
        final Settings.Builder settings = sinkSettings(SCRAM, topic);
        putTrustStore(settings, SCRAM.trustStore());
        putScramLogin(settings, "wrong-" + SCRAM_PASSWORD);

        assertAuditMessageHandedToFallback(settings.build());
    }

    @Test
    public void detectsStoreTypesThatAreNotSet() throws Exception {
        final String topic = newTopic(MUTUAL_TLS);
        final Settings.Builder settings = sinkSettings(MUTUAL_TLS, topic);
        putTrustStore(settings, MUTUAL_TLS.trustStore().path());
        putKeyStore(settings, MUTUAL_TLS.clientKeyStore().path());

        assertAuditMessageArrives(MUTUAL_TLS, topic, settings.build());
    }

    @Test
    public void storesAuditMessageWithPemTrustStore() throws Exception {
        final String topic = newTopic(TLS);
        // Kafka reads PEM trust stores itself, so the plugin leaves this store type to the Kafka client.
        final Settings.Builder settings = sinkSettings(TLS, topic);
        settings.put(
            SINK_PREFIX + "ssl_truststore_location",
            FileHelper.getAbsoluteFilePathFromClassPath("auditlog/root-ca.pem").toString()
        );
        settings.put(SINK_PREFIX + "ssl_truststore_type", "PEM");

        assertAuditMessageArrives(TLS, topic, settings.build());
    }

    @Test
    public void rejectsMissingTrustStore() throws Exception {
        final String topic = newTopic(TLS);
        final Settings.Builder settings = sinkSettings(TLS, topic);
        putTrustStore(settings, Path.of("missing-truststore.bcfks"));

        assertSinkRejectsSettings(settings.build());
    }

    /**
     * ChaCha20-Poly1305 is not FIPS-approved. Outside FIPS mode the JDK negotiates it; the FIPS variant expects the
     * sink to refuse it, so this test also shows that the refusal there comes from the cipher suite alone.
     */
    @Test
    public void auditMessageOverChaCha20Poly1305CipherSuite() throws Exception {
        final String topic = newTopic(TLS);
        final Settings.Builder settings = sinkSettings(TLS, topic);
        putTrustStore(settings, TLS.trustStore());
        restrictToChaCha20Poly1305(settings);

        final KafkaSink sink = new KafkaSink("kafka", settings.build(), "plugins.security.audit.config", null);
        try {
            assertThat(sink.doStore(validAuditMessage()), is(true));
            assertThat(TLS.awaitRecords(topic, 1), hasSize(1));
        } finally {
            sink.close();
        }
    }

    protected static void restrictToChaCha20Poly1305(final Settings.Builder settings) {
        settings.put(SINK_PREFIX + "ssl_enabled_protocols", "TLSv1.3");
        settings.put(SINK_PREFIX + "ssl_cipher_suites", CHACHA20_POLY1305_CIPHER_SUITE);
    }

    protected static String newTopic(final KafkaBrokerRule broker) throws Exception {
        final String topic = "audit-" + UUID.randomUUID();
        broker.createTopic(topic);
        return topic;
    }

    protected static AuditMessage validAuditMessage() {
        return MockAuditMessageFactory.validAuditMessage(AuditCategory.MISSING_PRIVILEGES);
    }

    /**
     * The sink settings that reach {@code broker} over TLS, without any store: tests add the stores they need. The sink
     * maps {@code _} in its setting keys back to {@code .} for the producer.
     */
    protected static Settings.Builder sinkSettings(final KafkaBrokerRule broker, final String topic) {
        return Settings.builder()
            .put("path.home", ".")
            .put("plugins.security.audit.type", "kafka")
            .put(SINK_PREFIX + "bootstrap_servers", broker.bootstrapServers())
            .put(SINK_PREFIX + "security_protocol", "SSL")
            .put(SINK_PREFIX + "topic_name", topic)
            .put(SINK_PREFIX + "client_id", "opensearch_cluster_1")
            // Without it the producer waits up to 60 seconds for metadata it can never get from a refusing broker.
            .put(SINK_PREFIX + "max_block_ms", "10000");
    }

    /** Logs in as {@link #SCRAM_USER} with SCRAM-SHA-512 over TLS. */
    protected static void putScramLogin(final Settings.Builder settings, final String password) {
        settings.put(SINK_PREFIX + "security_protocol", "SASL_SSL");
        settings.put(SINK_PREFIX + "sasl_mechanism", "SCRAM-SHA-512");
        settings.put(SINK_PREFIX + "sasl_jaas_config", KafkaBrokerRule.scramJaasConfig(SCRAM_USER, password));
    }

    protected static void putTrustStore(final Settings.Builder settings, final TypedStore trustStore) {
        putTrustStore(settings, trustStore.path());
        settings.put(SINK_PREFIX + "ssl_truststore_type", trustStore.type());
    }

    /** A trust store without a type, which the sink then detects from the file. */
    protected static void putTrustStore(final Settings.Builder settings, final Path location) {
        settings.put(SINK_PREFIX + "ssl_truststore_location", location.toString());
        settings.put(SINK_PREFIX + "ssl_truststore_password", KafkaBrokerRule.STORE_PASSWORD);
    }

    protected static void putKeyStore(final Settings.Builder settings, final TypedStore keyStore) {
        putKeyStore(settings, keyStore.path());
        settings.put(SINK_PREFIX + "ssl_keystore_type", keyStore.type());
    }

    /** A key store without a type, which the sink then detects from the file. */
    protected static void putKeyStore(final Settings.Builder settings, final Path location) {
        settings.put(SINK_PREFIX + "ssl_keystore_location", location.toString());
        settings.put(SINK_PREFIX + "ssl_keystore_password", KafkaBrokerRule.STORE_PASSWORD);
        settings.put(SINK_PREFIX + "ssl_key_password", KafkaBrokerRule.STORE_PASSWORD);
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

    /** A sink whose configuration it refuses stores nothing: {@link KafkaSink#doStore} returns {@code false}. */
    protected static void assertSinkRejectsSettings(final Settings settings) throws Exception {
        final KafkaSink sink = new KafkaSink("kafka", settings, "plugins.security.audit.config", null);
        try {
            assertThat(sink.doStore(validAuditMessage()), is(false));
        } finally {
            sink.close();
        }
    }

    private static void assertAuditMessageArrives(final KafkaBrokerRule broker, final String topic, final Settings settings)
        throws Exception {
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
