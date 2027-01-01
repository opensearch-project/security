/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.api;

import java.util.Map;

import org.junit.After;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.opensearch.security.api.AbstractApiIntegrationTest.configJsonArray;
import static org.opensearch.security.api.PatchPayloadHelper.addOp;
import static org.opensearch.security.api.PatchPayloadHelper.patch;
import static org.opensearch.security.api.PatchPayloadHelper.removeOp;
import static org.opensearch.security.api.PatchPayloadHelper.replaceOp;
import static org.opensearch.security.support.ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH;
import static org.opensearch.security.support.ConfigConstants.SECURITY_UNSUPPORTED_RESTAPI_ALLOW_SECURITYCONFIG_MODIFICATION;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

/**
 * Checks the string length limit of the Security REST API through the real endpoints: the default, the dynamic cluster
 * setting, and stored values in PATCH and PUT requests.
 */
public class RestApiMaxStringLengthIntegrationTest {

    private static final String API = "_plugins/_security/api/";
    private static final String ROLE_PATH = API + "roles/string_length_role";
    private static final int LOWERED_LIMIT = 100;

    @ClassRule
    public static final LocalCluster CLUSTER = new LocalCluster.Builder().singleNode()
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .nodeSettings(Map.of(SECURITY_UNSUPPORTED_RESTAPI_ALLOW_SECURITYCONFIG_MODIFICATION, true))
        .build();

    @After
    public void cleanUp() {
        try (TestRestClient admin = CLUSTER.getAdminCertRestClient()) {
            try {
                assertStatus(setLimit(admin, null), 200);
            } finally {
                admin.delete(ROLE_PATH);
            }
        }
    }

    @Test
    public void securityConfigPatchAcceptsIdpMetadataSize() {
        try (TestRestClient admin = CLUSTER.getAdminCertRestClient()) {
            final String domain = admin.get(API + "securityconfig")
                .bodyAsJsonNode()
                .at("/config/dynamic/authc")
                .propertyNames()
                .iterator()
                .next();
            final String configPath = "/config/dynamic/authc/" + domain + "/http_authenticator/config";
            // Size of an IdP metadata document that a 4096-character limit rejected.
            final ToXContentObject config = (builder, params) -> builder.startObject()
                .field("metadata_content", "a".repeat(14_234))
                .endObject();

            assertStatus(admin.patch(API + "securityconfig", patch(addOp(configPath, config))), 200);
            assertStatus(admin.patch(API + "securityconfig", patch(removeOp(configPath))), 200);
        }
    }

    @Test
    public void loweredLimitAppliesWithoutRestartAndSkipsStoredValues() {
        try (TestRestClient admin = CLUSTER.getAdminCertRestClient()) {
            final String stored = "s".repeat(LOWERED_LIMIT * 2);
            final String newLongValue = "n".repeat(LOWERED_LIMIT + 1);
            assertStatus(admin.putJson(ROLE_PATH, role(stored, "cluster:monitor/main")), 201);
            assertStatus(setLimit(admin, LOWERED_LIMIT), 200);

            // The stored description is over the new limit, but it is not new input.
            assertStatus(admin.patch(ROLE_PATH, patch(replaceOp("/cluster_permissions", configJsonArray("cluster:monitor/health")))), 200);
            assertStatus(
                admin.patch(
                    API + "roles",
                    patch(replaceOp("/string_length_role/cluster_permissions", configJsonArray("cluster:monitor/main")))
                ),
                200
            );
            // A client that saves the whole entity with PUT sends the stored description back.
            assertStatus(admin.putJson(ROLE_PATH, role(stored, "cluster:monitor/health")), 200);
            final ToXContentObject bulk = (builder, params) -> builder.startObject()
                .field("string_length_role", role(stored, "cluster:monitor/main"))
                .endObject();
            assertStatus(admin.putJson(API + "roles", bulk), 200);

            // A new value over the lowered limit is rejected, so the cluster setting took effect.
            final TestRestClient.HttpResponse rejected = admin.patch(ROLE_PATH, patch(replaceOp("/description", newLongValue)));
            assertStatus(rejected, 400);
            assertThat(rejected.getBody(), containsString("maximum allowed length of " + LOWERED_LIMIT + " characters"));

            // After a reset, the default applies again.
            assertStatus(setLimit(admin, null), 200);
            assertStatus(admin.patch(ROLE_PATH, patch(replaceOp("/description", newLongValue))), 200);
        }
    }

    private static ToXContentObject role(final String description, final String clusterPermission) {
        return (builder, params) -> builder.startObject()
            .field("description", description)
            .array("cluster_permissions", clusterPermission)
            .endObject();
    }

    private static TestRestClient.HttpResponse setLimit(final TestRestClient admin, final Integer limit) {
        return admin.putJson("_cluster/settings", "{\"persistent\":{\"" + SECURITY_RESTAPI_MAX_STRING_LENGTH + "\":" + limit + "}}");
    }

    private static void assertStatus(final TestRestClient.HttpResponse response, final int status) {
        assertThat(response.getBody(), response.getStatusCode(), is(status));
    }
}
