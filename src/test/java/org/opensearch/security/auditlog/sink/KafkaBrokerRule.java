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

import java.lang.Thread.UncaughtExceptionHandler;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.admin.ScramMechanism;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.metadata.UserScramCredentialRecord;
import org.apache.kafka.common.network.ListenerName;
import org.apache.kafka.common.security.scram.ScramCredential;
import org.apache.kafka.common.security.scram.internals.ScramFormatter;
import org.apache.kafka.common.test.KafkaClusterTestKit;
import org.apache.kafka.common.test.TestKitNodes;
import org.apache.kafka.metadata.bootstrap.BootstrapMetadata;
import org.apache.kafka.server.common.ApiMessageAndVersion;
import org.apache.kafka.server.common.MetadataVersion;
import org.junit.rules.ExternalResource;

import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.security.test.helper.file.FileHelper.TypedStore;

import static org.awaitility.Awaitility.await;

/**
 * Runs a single-node Kafka cluster for the audit sink tests, either on plaintext or on TLS. The TLS stores are resolved
 * per mode ({@link FileHelper#resolveStore}): JKS outside FIPS mode, BCFKS in FIPS mode.
 */
public final class KafkaBrokerRule extends ExternalResource {

    static final String STORE_PASSWORD = "changeit";

    private static final String BROKER_LISTENER = "EXTERNAL";
    private static final String CONTROLLER_LISTENER = "CONTROLLER";
    private static final Duration RECORD_TIMEOUT = Duration.ofSeconds(30);

    private final boolean tls;
    private final String clientAuth;
    private final String scramUser;
    private final String scramPassword;
    private final TypedStore brokerKeyStore = FileHelper.resolveStore("node-0-keystore");
    private final TypedStore clientKeyStore = FileHelper.resolveStore("kirk-keystore");
    private final TypedStore trustStore = FileHelper.resolveStore("truststore");

    private KafkaClusterTestKit cluster;
    private UncaughtExceptionHandler originalHandler;

    private KafkaBrokerRule(final boolean tls, final String clientAuth, final String scramUser, final String scramPassword) {
        this.tls = tls;
        this.clientAuth = clientAuth;
        this.scramUser = scramUser;
        this.scramPassword = scramPassword;
    }

    static KafkaBrokerRule plaintext() {
        return new KafkaBrokerRule(false, null, null, null);
    }

    /**
     * @param clientAuth the broker's {@code ssl.client.auth}: {@code none}, {@code requested} or {@code required}
     */
    static KafkaBrokerRule tls(final String clientAuth) {
        return new KafkaBrokerRule(true, clientAuth, null, null);
    }

    /**
     * A broker that accepts TLS without client certificates and authenticates clients with SCRAM-SHA-512. {@code user} exists
     * from the start with {@code password}.
     */
    static KafkaBrokerRule scram(final String user, final String password) {
        return new KafkaBrokerRule(true, "none", user, password);
    }

    @Override
    protected void before() throws Exception {
        // The Kafka test kit replaces the default handler; the test runner relies on its own.
        originalHandler = Thread.getDefaultUncaughtExceptionHandler();

        // A SCRAM user has to exist before the first login, so it goes into the metadata the cluster is formatted with.
        final TestKitNodes.Builder nodesBuilder = scramUser == null
            ? new TestKitNodes.Builder()
            : new TestKitNodes.Builder(bootstrapMetadataWithScramUser());
        final TestKitNodes nodes = nodesBuilder.setCombined(true)
            .setNumBrokerNodes(1)
            .setNumControllerNodes(1)
            .setBrokerListenerName(ListenerName.normalised(BROKER_LISTENER))
            .setControllerListenerName(ListenerName.normalised(CONTROLLER_LISTENER))
            .build();
        final KafkaClusterTestKit.Builder builder = new KafkaClusterTestKit.Builder(nodes).setConfigProp(
            "offsets.topic.replication.factor",
            "1"
        ).setConfigProp("transaction.state.log.replication.factor", "1").setConfigProp("transaction.state.log.min.isr", "1");
        if (tls) {
            final String brokerProtocol = scramUser == null ? "SSL" : "SASL_SSL";
            // The test kit only declares PLAINTEXT listeners, but keeps a protocol map set through setConfigProp.
            builder.setConfigProp(
                "listener.security.protocol.map",
                BROKER_LISTENER + ":" + brokerProtocol + "," + CONTROLLER_LISTENER + ":PLAINTEXT"
            )
                .setConfigProp("ssl.keystore.location", brokerKeyStore.path().toString())
                .setConfigProp("ssl.keystore.type", brokerKeyStore.type())
                .setConfigProp("ssl.keystore.password", STORE_PASSWORD)
                .setConfigProp("ssl.key.password", STORE_PASSWORD)
                .setConfigProp("ssl.truststore.location", trustStore.path().toString())
                .setConfigProp("ssl.truststore.type", trustStore.type())
                .setConfigProp("ssl.truststore.password", STORE_PASSWORD)
                .setConfigProp("ssl.client.auth", clientAuth);
        }
        if (scramUser != null) {
            final String mechanism = ScramMechanism.SCRAM_SHA_512.mechanismName();
            // The broker talks to itself over the same listener, so it logs in as the SCRAM user as well.
            builder.setConfigProp("sasl.enabled.mechanisms", mechanism)
                .setConfigProp("sasl.mechanism.inter.broker.protocol", mechanism)
                .setConfigProp(
                    "listener.name."
                        + BROKER_LISTENER.toLowerCase(Locale.ROOT)
                        + "."
                        + mechanism.toLowerCase(Locale.ROOT)
                        + ".sasl.jaas.config",
                    scramJaasConfig(scramUser, scramPassword)
                );
        }
        cluster = builder.build();
        cluster.format();
        cluster.startup();
        cluster.waitForReadyBrokers();
    }

    /** The default bootstrap metadata of the test kit plus a SCRAM-SHA-512 credential for the SCRAM user. */
    private BootstrapMetadata bootstrapMetadataWithScramUser() throws Exception {
        final ScramCredential credential = new ScramFormatter(org.apache.kafka.common.security.scram.internals.ScramMechanism.SCRAM_SHA_512)
            .generateCredential(scramPassword, 4096);
        final UserScramCredentialRecord scramUserRecord = new UserScramCredentialRecord().setName(scramUser)
            .setMechanism(ScramMechanism.SCRAM_SHA_512.type())
            .setSalt(credential.salt())
            .setStoredKey(credential.storedKey())
            .setServerKey(credential.serverKey())
            .setIterations(credential.iterations());
        final List<ApiMessageAndVersion> records = new ArrayList<>(
            BootstrapMetadata.fromVersion(MetadataVersion.latestTesting(), "testkit").records()
        );
        records.add(new ApiMessageAndVersion(scramUserRecord, (short) 0));
        return BootstrapMetadata.fromRecords(records, "testkit");
    }

    static String scramJaasConfig(final String user, final String password) {
        return "org.apache.kafka.common.security.scram.ScramLoginModule required username=\"" + user + "\" password=\"" + password + "\";";
    }

    @Override
    protected void after() {
        try {
            if (cluster != null) {
                cluster.close();
            }
        } catch (Exception e) {
            throw new IllegalStateException("Could not stop the Kafka cluster.", e);
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(originalHandler);
        }
    }

    /** The trust store that holds the CA of the broker certificate. */
    TypedStore trustStore() {
        return trustStore;
    }

    /** The key store with the client certificate that a broker with {@code ssl.client.auth=required} accepts. */
    TypedStore clientKeyStore() {
        return clientKeyStore;
    }

    String bootstrapServers() {
        return cluster.bootstrapServers();
    }

    /**
     * The client properties that reach this broker: bootstrap servers and, on TLS, the trust store and optionally the
     * client certificate. Keys are Kafka client keys such as {@code ssl.truststore.location}.
     */
    Map<String, String> clientProperties(final boolean withClientCertificate) {
        final Map<String, String> props = new LinkedHashMap<>();
        props.put("bootstrap.servers", bootstrapServers());
        if (tls) {
            props.put("security.protocol", scramUser == null ? "SSL" : "SASL_SSL");
            props.put("ssl.truststore.location", trustStore.path().toString());
            props.put("ssl.truststore.type", trustStore.type());
            props.put("ssl.truststore.password", STORE_PASSWORD);
            if (withClientCertificate) {
                props.put("ssl.keystore.location", clientKeyStore.path().toString());
                props.put("ssl.keystore.type", clientKeyStore.type());
                props.put("ssl.keystore.password", STORE_PASSWORD);
                props.put("ssl.key.password", STORE_PASSWORD);
            }
        }
        if (scramUser != null) {
            props.put("sasl.mechanism", ScramMechanism.SCRAM_SHA_512.mechanismName());
            props.put("sasl.jaas.config", scramJaasConfig(scramUser, scramPassword));
        }
        return props;
    }

    void createTopic(final String topic) throws Exception {
        try (Admin admin = cluster.admin(new HashMap<>(clientProperties(true)))) {
            admin.createTopics(List.of(new NewTopic(topic, 1, (short) 1))).all().get();
        }
    }

    /**
     * Reads the topic from its beginning until it holds at least {@code expected} records, or fails after
     * {@link #RECORD_TIMEOUT}. The consumer is assigned the partition directly, so no consumer group has to form.
     */
    List<ConsumerRecord<Long, String>> awaitRecords(final String topic, final int expected) {
        final Map<String, Object> props = new HashMap<>(clientProperties(true));
        props.put("key.deserializer", "org.apache.kafka.common.serialization.LongDeserializer");
        props.put("value.deserializer", "org.apache.kafka.common.serialization.StringDeserializer");
        final List<ConsumerRecord<Long, String>> records = new ArrayList<>();
        try (KafkaConsumer<Long, String> consumer = new KafkaConsumer<>(props)) {
            final TopicPartition partition = new TopicPartition(topic, 0);
            consumer.assign(List.of(partition));
            consumer.seekToBeginning(List.of(partition));
            await().atMost(RECORD_TIMEOUT).until(() -> {
                consumer.poll(Duration.ofMillis(200)).forEach(records::add);
                return records.size() >= expected;
            });
        }
        return records;
    }
}
