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
