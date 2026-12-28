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

import java.net.URL;
import java.net.URLClassLoader;

import org.apache.kafka.clients.producer.ProducerConfig;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.yaml.YamlXContent;
import org.opensearch.security.auditlog.AbstractAuditlogUnitTest;
import org.opensearch.security.auditlog.helper.MockAuditMessageFactory;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.test.helper.file.FileHelper;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

public class KafkaSinkTest extends AbstractAuditlogUnitTest {

    @ClassRule
    public static final KafkaBrokerRule KAFKA = KafkaBrokerRule.plaintext();

    @BeforeClass
    public static void createTopic() throws Exception {
        KAFKA.createTopic("compliance");
    }

    /**
     * On a node the context class loader is the one of OpenSearch, which does not see the Kafka client of the plugin. The
     * sink has to create its producer anyway.
     */
    @Test
    public void storesAuditMessageWhenContextClassLoaderCannotSeeKafka() throws Exception {
        // Initialized with the test class loader first, so that a failing producer cannot leave ProducerConfig broken for
        // the other tests of this JVM.
        ProducerConfig.configNames();
        KAFKA.createTopic("context-class-loader");
        final Settings settings = Settings.builder()
            .put("path.home", ".")
            .put("plugins.security.audit.type", "kafka")
            .put("plugins.security.audit.config.bootstrap_servers", KAFKA.bootstrapServers())
            .put("plugins.security.audit.config.topic_name", "context-class-loader")
            .build();

        final Thread thread = Thread.currentThread();
        final ClassLoader originalClassLoader = thread.getContextClassLoader();
        final AuditLogSink sink;
        try (URLClassLoader withoutKafka = new URLClassLoader(new URL[0], ClassLoader.getPlatformClassLoader())) {
            thread.setContextClassLoader(withoutKafka);
            sink = new SinkProvider(settings, null, null, null, null).getDefaultSink();
        } finally {
            thread.setContextClassLoader(originalClassLoader);
        }

        try {
            assertThat(sink.doStore(MockAuditMessageFactory.validAuditMessage(AuditCategory.MISSING_PRIVILEGES)), is(true));
            assertThat(KAFKA.awaitRecords("context-class-loader", 1), hasSize(1));
        } finally {
            sink.close();
        }
    }

    @Test
    public void testKafka() throws Exception {
        String configYml = FileHelper.loadFile("auditlog/endpoints/sink/configuration_kafka.yml")
            .replace("_RPLC_BOOTSTRAP_SERVERS_", KAFKA.bootstrapServers());

        Settings.Builder settingsBuilder = Settings.builder().loadFromSource(configYml, YamlXContent.yamlXContent.mediaType());

        Settings settings = settingsBuilder.put("path.home", ".").build();
        SinkProvider provider = new SinkProvider(settings, null, null, null, null);
        AuditLogSink sink = provider.getDefaultSink();

        try {
            assertThat(sink.getClass(), is(KafkaSink.class));
            boolean success = sink.doStore(MockAuditMessageFactory.validAuditMessage(AuditCategory.MISSING_PRIVILEGES));
            Assert.assertTrue(success);

            assertThat(KAFKA.awaitRecords("compliance", 1), hasSize(1));
        } finally {
            sink.close();
        }
    }
}
