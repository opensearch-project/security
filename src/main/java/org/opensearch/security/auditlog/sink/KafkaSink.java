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

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Properties;

import org.apache.kafka.clients.producer.Callback;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.Producer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.producer.RecordMetadata;
import org.apache.kafka.common.serialization.LongSerializer;
import org.apache.kafka.common.serialization.StringSerializer;

import org.opensearch.common.settings.Settings;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.auditlog.impl.AuditMessage;
import org.opensearch.security.support.PemKeyReader;

public class KafkaSink extends AuditLogSink {

    private final String[] mandatoryProperties = new String[] { "bootstrap_servers", "topic_name" };
    private boolean valid = true;
    private Producer<Long, String> producer;
    private String topicName;

    public KafkaSink(final String name, final Settings settings, final String settingsPrefix, AuditLogSink fallbackSink) {
        super(name, settings, settingsPrefix, fallbackSink);

        Settings sinkSettings = settings.getAsSettings(settingsPrefix);
        checkMandatorySinkSettings(sinkSettings);

        if (!valid) {
            log.error("Failed to configure Kafka producer, please check the logfile.");
            return;
        }

        topicName = sinkSettings.get("topic_name");

        final Properties producerProps;
        try {
            producerProps = producerProperties(sinkSettings);
        } catch (IllegalArgumentException | UncheckedIOException e) {
            log.error("Failed to configure Kafka producer: {}", e.getMessage());
            this.valid = false;
            return;
        }

        // map path of
        // ssl.keystore.location
        // ssl.truststore.location
        // sasl.kerberos.kinit.cmd

        final Thread thread = Thread.currentThread();
        final ClassLoader originalClassLoader = thread.getContextClassLoader();
        try {
            // The Kafka client loads its own classes, such as the serializers and its default SASL classes, through the
            // context class loader. On a node that is the class loader of OpenSearch, which does not see the plugin's
            // Kafka client, so creating the producer would fail and stop the node.
            thread.setContextClassLoader(KafkaSink.class.getClassLoader());
            this.producer = AccessController.doPrivilegedChecked(() -> new KafkaProducer<Long, String>(producerProps));
        } catch (Exception e) {
            log.error("Failed to configure Kafka producer due to ", e);
            this.valid = false;
        } finally {
            thread.setContextClassLoader(originalClassLoader);
        }

    }

    @Override
    protected boolean doStore(AuditMessage msg) {
        if (!valid || producer == null) {
            return false;
        }

        ProducerRecord<Long, String> data = new ProducerRecord<Long, String>(topicName, msg.toJson());
        producer.send(data, new Callback() {

            @Override
            public void onCompletion(RecordMetadata metadata, Exception exception) {
                if (exception == null) {
                    // log trace?
                } else {
                    log.error("Could not store message on Kafka topic {}", topicName, exception);
                    fallbackSink.store(msg);
                }

            }
        });
        return true;
    }

    @Override
    public boolean isHandlingBackpressure() {
        return true;
    }

    /**
     * The producer properties for the sink settings: each setting key with {@code _} replaced by {@code .}, except
     * {@code topic_name}, plus the serializers of the sink.
     */
    static Properties producerProperties(final Settings sinkSettings) {
        final Properties producerProps = new Properties();
        for (String key : sinkSettings.names()) {
            if (!key.equals("topic_name")) {
                producerProps.put(key.replace('_', '.'), sinkSettings.get(key));
            }
        }
        producerProps.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, LongSerializer.class.getName());
        producerProps.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        resolveStoreType(producerProps, "ssl.keystore");
        resolveStoreType(producerProps, "ssl.truststore");
        selectTlsProviderForPkcs11KeyStore(producerProps);
        return producerProps;
    }

    /**
     * BC JSSE cannot sign with a private key that stays on a PKCS#11 token, so with a PKCS#11 key store the producer runs
     * TLS on the JDK's SunJSSE, as the node's own TLS does. A TLS provider that is configured is kept.
     */
    private static void selectTlsProviderForPkcs11KeyStore(final Properties producerProps) {
        final boolean pkcs11KeyStore = PemKeyReader.PKCS11.equalsIgnoreCase(producerProps.getProperty("ssl.keystore.type"));
        if (pkcs11KeyStore && producerProps.getProperty("ssl.provider") == null) {
            producerProps.put("ssl.provider", "SunJSSE");
        }
    }

    /**
     * The Kafka client loads its key store and trust store itself. Their type goes through {@link PemKeyReader#extractStoreType}
     * like every other store of the plugin: an unset type is detected from the file instead of Kafka's default JKS, and FIPS mode
     * rejects JKS, PKCS12 and JCEKS stores. Kafka's own {@code PEM} type is left to the Kafka client.
     */
    private static void resolveStoreType(final Properties producerProps, final String store) {
        final String location = producerProps.getProperty(store + ".location");
        final String type = producerProps.getProperty(store + ".type");
        if (location == null || "PEM".equalsIgnoreCase(type)) {
            return;
        }
        producerProps.put(store + ".type", PemKeyReader.extractStoreType(location, type));
    }

    private void checkMandatorySinkSettings(Settings sinkSettings) {
        for (String mandatory : mandatoryProperties) {
            String value = sinkSettings.get(mandatory);
            if (value == null || value.length() == 0) {
                log.error("No value for {} provided in configuration, this endpoint will not work.", value);
                this.valid = false;
            }
        }
    }

    @Override
    public void close() throws IOException {
        if (producer != null) {
            valid = false;
            producer.close();
        }
    }
}
