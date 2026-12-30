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

package org.opensearch.security.securityconf.impl.v7;

import java.util.Map;

import org.junit.Test;

import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.support.ConfigHelper;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.Assert.assertThrows;

public class InternalUserV7Test {

    private static final String HASH = "$2y$12$NmKhjNssNgSIj8iXT7SYxeXvMA1E95a9tCO2ryF5mpHFsmbuKVoGy";

    @Test
    public void storedUserWithTopLevelServiceFieldLoads() throws Exception {
        final String json = """
            {
              "_meta": { "type": "internalusers", "config_version": 2 },
              "boolean_field": { "hash": "%1$s", "service": true, "attributes": { "service": "true" } },
              "string_field": { "hash": "%1$s", "service": "false" }
            }
            """.formatted(HASH);

        final SecurityDynamicConfiguration<InternalUserV7> fromIndex = SecurityDynamicConfiguration.fromJson(
            json,
            CType.INTERNALUSERS,
            2,
            0,
            0
        );
        final SecurityDynamicConfiguration<InternalUserV7> fromYaml = ConfigHelper.fromYamlString("""
            _meta:
              type: "internalusers"
              config_version: 2
            yaml_user:
              hash: "%s"
              service: true
            """.formatted(HASH), CType.INTERNALUSERS, 2, 0, 0);

        assertThat(fromIndex.getCEntry("boolean_field").getHash(), equalTo(HASH));
        assertThat(fromIndex.getCEntry("boolean_field").getAttributes(), equalTo(Map.of("service", "true")));
        assertThat(fromIndex.getCEntry("string_field").getHash(), equalTo(HASH));
        assertThat(fromYaml.getCEntry("yaml_user").getHash(), equalTo(HASH));
    }

    @Test
    public void topLevelServiceFieldIsNotWritten() throws Exception {
        final InternalUserV7 user = DefaultObjectMapper.readValue("""
            { "hash": "%s", "service": true }
            """.formatted(HASH), InternalUserV7.class);
        final SecurityDynamicConfiguration<InternalUserV7> configuration = SecurityDynamicConfiguration.empty(CType.INTERNALUSERS);
        configuration.putCEntry("user", user);

        assertThat(DefaultObjectMapper.writeValueAsString(user, false), not(containsString("service")));
        assertThat(XContentHelper.toXContent(configuration, XContentType.JSON, false).utf8ToString(), not(containsString("service")));
    }

    @Test
    public void otherUnknownTopLevelFieldIsRejected() {
        final Exception fromObjectMapper = assertThrows(Exception.class, () -> DefaultObjectMapper.readValue("""
            { "hash": "%s", "unknown_field": true }
            """.formatted(HASH), InternalUserV7.class));
        final Exception fromYaml = assertThrows(Exception.class, () -> ConfigHelper.fromYamlString("""
            _meta:
              type: "internalusers"
              config_version: 2
            yaml_user:
              hash: "%s"
              service: true
              unknown_field: true
            """.formatted(HASH), CType.INTERNALUSERS, 2, 0, 0));

        assertThat(fromObjectMapper.getMessage(), containsString("Unrecognized field unknown_field"));
        assertThat(fromYaml.getMessage(), containsString("Unrecognized field unknown_field"));
    }
}
