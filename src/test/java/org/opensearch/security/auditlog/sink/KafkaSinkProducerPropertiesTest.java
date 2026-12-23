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

import java.util.Properties;

import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.test.helper.file.FileHelper;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

/**
 * The producer properties for the store settings of the sink: the TLS provider for the key store types, and the store types that
 * are not set. Only the tests without a store type read the store files.
 */
public class KafkaSinkProducerPropertiesTest {

    @Test
    public void pkcs11KeyStoreRunsTlsOnSunJsse() {
        final Properties props = KafkaSink.producerProperties(keyStore("PKCS11").build());

        assertThat(props.getProperty("ssl.provider"), is("SunJSSE"));
    }

    @Test
    public void pkcs11KeyStoreKeepsAConfiguredTlsProvider() {
        final Properties props = KafkaSink.producerProperties(keyStore("PKCS11").put("ssl_provider", "BCJSSE").build());

        assertThat(props.getProperty("ssl.provider"), is("BCJSSE"));
    }

    @Test
    public void fileKeyStoreKeepsTheDefaultTlsProvider() {
        final Properties props = KafkaSink.producerProperties(keyStore("BCFKS").build());

        assertThat(props.getProperty("ssl.provider"), is(nullValue()));
    }

    /**
     * Kafka assumes JKS for a store without a type, so only a store of another type shows that the sink detects the type.
     */
    @Test
    public void detectsStoreTypesThatAreNotSet() {
        final Settings settings = Settings.builder()
            .put("bootstrap_servers", "localhost:9093")
            .put("topic_name", "audit")
            .put("security_protocol", "SSL")
            .put("ssl_keystore_location", FileHelper.getAbsoluteFilePathFromClassPath("auditlog/kirk-keystore.bcfks").toString())
            .put("ssl_truststore_location", FileHelper.getAbsoluteFilePathFromClassPath("auditlog/truststore.bcfks").toString())
            .build();

        final Properties props = KafkaSink.producerProperties(settings);

        assertThat(props.getProperty("ssl.keystore.type"), is("BCFKS"));
        assertThat(props.getProperty("ssl.truststore.type"), is("BCFKS"));
    }

    private static Settings.Builder keyStore(final String type) {
        return Settings.builder()
            .put("bootstrap_servers", "localhost:9093")
            .put("topic_name", "audit")
            .put("security_protocol", "SSL")
            .put("ssl_keystore_location", "keystore.placeholder")
            .put("ssl_keystore_type", type);
    }
}
