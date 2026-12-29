/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.privileges;

import java.util.List;
import java.util.Map;

import org.apache.hc.core5.http.message.BasicHeader;
import org.apache.http.HttpStatus;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.test.framework.ApiTokenConfig;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.opensearch.security.support.ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;

/**
 * An API token is a bearer credential for the data plane. It must not be able to call the Security REST API, however it
 * got there: through {@code restapi:admin/*} permissions on the token, or because the token's user name was mapped to a
 * role listed in {@code plugins.security.restapi.roles_enabled}.
 */
public class ApiTokenSecurityRestApiTest {

    static final TestSecurityConfig.User ADMIN_USER = new TestSecurityConfig.User("admin").roles(ALL_ACCESS);

    private static final String API_TOKENS = "_plugins/_security/api/apitokens";
    private static final String DENIED = "API tokens cannot be used to call the Security REST API";

    /** Granular REST API permissions are on, so a token can hold restapi:admin/* permissions. */
    @ClassRule
    public static final LocalCluster GRANULAR = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .users(ADMIN_USER)
        .nodeSettings(
            Map.of(
                SECURITY_RESTAPI_ROLES_ENABLED,
                List.of("user_" + ADMIN_USER.getName() + "__" + ALL_ACCESS.getName(), "all_access"),
                "plugins.security.restapi.admin.enabled",
                true
            )
        )
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .apiToken(new ApiTokenConfig().enabled(true))
        .build();

    /** Default settings: restapi.admin.enabled is false. */
    @ClassRule
    public static final LocalCluster DEFAULTS = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .users(ADMIN_USER)
        .nodeSettings(Map.of(SECURITY_RESTAPI_ROLES_ENABLED, List.of("user_" + ADMIN_USER.getName() + "__" + ALL_ACCESS.getName())))
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .apiToken(new ApiTokenConfig().enabled(true))
        .build();

    private static String createToken(LocalCluster cluster, String name, String clusterPermissions) {
        try (TestRestClient admin = cluster.getRestClient(ADMIN_USER)) {
            HttpResponse response = admin.postJson(
                API_TOKENS,
                "{\"name\":\"" + name + "\",\"cluster_permissions\":" + clusterPermissions + ",\"duration_seconds\":3600}"
            );
            response.assertStatusCode(HttpStatus.SC_OK);
            return response.getTextFromJsonBody("/token").toString();
        }
    }

    private static TestRestClient asToken(LocalCluster cluster, String token) {
        return cluster.getRestClient(new BasicHeader("Authorization", "ApiKey " + token));
    }

    private static void assertDenied(HttpResponse response) {
        response.assertStatusCode(HttpStatus.SC_FORBIDDEN);
        assertThat(response.getBody(), containsString(DENIED));
    }

    @Test
    public void tokenWithRestApiAdminPermissionCannotReadSecurityConfig() {
        String token = createToken(GRANULAR, "read-internalusers", "[\"restapi:admin/internalusers\"]");
        try (TestRestClient client = asToken(GRANULAR, token)) {
            assertDenied(client.get("_plugins/_security/api/internalusers"));
        }
    }

    @Test
    public void tokenWithRestApiAdminPermissionCannotChangeRolesOrMappings() {
        String roleToken = createToken(GRANULAR, "write-roles", "[\"restapi:admin/roles\"]");
        try (TestRestClient client = asToken(GRANULAR, roleToken)) {
            assertDenied(client.putJson("_plugins/_security/api/roles/created_by_token", "{\"cluster_permissions\":[\"*\"]}"));
        }
        String mappingToken = createToken(GRANULAR, "write-rolesmapping", "[\"restapi:admin/rolesmapping\"]");
        try (TestRestClient client = asToken(GRANULAR, mappingToken)) {
            assertDenied(
                client.putJson("_plugins/_security/api/rolesmapping/created_by_token", "{\"users\":[\"token:write-rolesmapping\"]}")
            );
        }
        try (TestRestClient admin = GRANULAR.getRestClient(ADMIN_USER)) {
            admin.get("_plugins/_security/api/roles/created_by_token").assertStatusCode(HttpStatus.SC_NOT_FOUND);
            admin.get("_plugins/_security/api/rolesmapping/created_by_token").assertStatusCode(HttpStatus.SC_NOT_FOUND);
        }
    }

    @Test
    public void tokenMappedToRestAdminRoleCannotCallSecurityApiOrIssueTokens() {
        try (TestRestClient admin = GRANULAR.getRestClient(ADMIN_USER)) {
            admin.putJson("_plugins/_security/api/rolesmapping/all_access", "{\"users\":[\"token:mapped\"]}")
                .assertStatusCode(HttpStatus.SC_CREATED);
        }
        String token = createToken(GRANULAR, "mapped", "[\"cluster_monitor\"]");
        try (TestRestClient client = asToken(GRANULAR, token)) {
            assertDenied(client.get("_plugins/_security/api/internalusers"));
            assertDenied(client.postJson(API_TOKENS, "{\"name\":\"minted\",\"cluster_permissions\":[\"*\"],\"duration_seconds\":60}"));
            assertDenied(client.get(API_TOKENS));
        }
        try (TestRestClient admin = GRANULAR.getRestClient(ADMIN_USER)) {
            HttpResponse tokens = admin.get(API_TOKENS);
            tokens.assertStatusCode(HttpStatus.SC_OK);
            assertThat(tokens.getBody(), not(containsString("minted")));
        }
    }

    @Test
    public void tokenStillWorksForItsOwnDataPlanePermissions() {
        String token = createToken(GRANULAR, "monitor", "[\"cluster_monitor\"]");
        try (TestRestClient client = asToken(GRANULAR, token)) {
            client.get("_cluster/health").assertStatusCode(HttpStatus.SC_OK);
            client.get("_plugins/_security/authinfo").assertStatusCode(HttpStatus.SC_OK);
        }
    }

    @Test
    public void tokenIsDeniedWithDefaultSettingsToo() {
        String token = createToken(DEFAULTS, "default-read-internalusers", "[\"restapi:admin/internalusers\"]");
        try (TestRestClient client = asToken(DEFAULTS, token)) {
            assertDenied(client.get("_plugins/_security/api/internalusers"));
        }
    }
}
