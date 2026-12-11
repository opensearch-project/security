/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 */
package org.opensearch.security.systemindex;

import java.util.List;
import java.util.Map;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin1;
import org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin2;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.support.ConfigConstants.OPENDISTRO_SECURITY_DEFAULT_CONFIG_INDEX;
import static org.opensearch.security.support.ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED;
import static org.opensearch.security.support.ConfigConstants.SECURITY_SYSTEM_INDICES_ENABLED_KEY;
import static org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin1.SYSTEM_INDEX_1;
import static org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin2.SYSTEM_INDEX_2;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;

public class SystemIndexDisabledTests {

    private static final String GRANTED_INDEX = "regular-index";
    private static final String NOT_GRANTED_INDEX = "other-regular-index";

    public static final AuthcDomain AUTHC_DOMAIN = new AuthcDomain("basic", 0).httpAuthenticatorWithChallenge("basic").backend("internal");

    // do_not_fail_on_forbidden is off, so a search the plugin is not permitted gets 403 instead of an empty result.
    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .doNotFailOnForbidden(false)
        .authc(AUTHC_DOMAIN)
        .users(USER_ADMIN)
        .plugin(SystemIndexPlugin1.class, SystemIndexPlugin2.class)
        .nodeSettings(
            Map.of(
                SECURITY_RESTAPI_ROLES_ENABLED,
                List.of("user_" + USER_ADMIN.getName() + "__" + ALL_ACCESS.getName()),
                SECURITY_SYSTEM_INDICES_ENABLED_KEY,
                false
            )
        )
        .build();

    /**
     * With system index protection disabled, the item for the other plugin's system index is refused, because the
     * plugin's declared permissions do not cover it.
     */
    @Test
    public void testPluginCannotIndexIntoAnotherPluginsSystemIndexWhenProtectionIsDisabled() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.put(SYSTEM_INDEX_1);
            client.put(SYSTEM_INDEX_2);
        }
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            HttpResponse response = client.put("try-create-and-bulk-mixed-index");

            response.assertStatusCode(RestStatus.OK.getStatus());
            assertThat(response.getBody(), containsString("\"errors\":true"));
            assertThat(response.getIntFromJsonBody("/items/0/index/status"), equalTo(RestStatus.CREATED.getStatus()));
            assertThat(response.getIntFromJsonBody("/items/1/index/status"), equalTo(RestStatus.FORBIDDEN.getStatus()));
            assertThat(
                response.getTextFromJsonBody("/items/1/index/error/reason"),
                containsString("User [name=plugin:org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin1")
            );
        }
    }

    /**
     * With system index protection disabled, a plugin reads a regular index only when its declared permissions grant it.
     */
    @Test
    public void testPluginSearchOnRegularIndexFollowsDeclaredPermissionsWhenProtectionIsDisabled() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.put(GRANTED_INDEX);
            client.put(NOT_GRANTED_INDEX);
        }
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            client.get("search-on-system-index/" + GRANTED_INDEX).assertStatusCode(RestStatus.OK.getStatus());

            HttpResponse response = client.get("search-on-system-index/" + NOT_GRANTED_INDEX);
            response.assertStatusCode(RestStatus.FORBIDDEN.getStatus());
            assertThat(
                response.getBody(),
                containsString("User [name=plugin:org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin1")
            );
        }
    }

    /**
     * With system index protection disabled, a plugin still searches its own system index.
     */
    @Test
    public void testPluginSearchOnItsSystemIndexWhenProtectionIsDisabled() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.put(SYSTEM_INDEX_1);
        }
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            client.get("search-on-system-index/" + SYSTEM_INDEX_1).assertStatusCode(RestStatus.OK.getStatus());
            client.get("search-on-system-index/" + SYSTEM_INDEX_2).assertStatusCode(RestStatus.FORBIDDEN.getStatus());
        }
    }

    /**
     * With system index protection disabled, only the security index keeps reads non-realtime.
     */
    @Test
    public void testPluginGetOnItsSystemIndexIsRealtimeWhenProtectionIsDisabled() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.delete(SYSTEM_INDEX_1);
            client.putJson(SYSTEM_INDEX_1, "{\"settings\":{\"index.refresh_interval\":\"-1\"}}")
                .assertStatusCode(RestStatus.OK.getStatus());
        }
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            HttpResponse response = client.put("write-then-read-on-system-index/" + SYSTEM_INDEX_1 + "/doc1");

            response.assertStatusCode(RestStatus.OK.getStatus());
            assertThat(response.getBooleanFromJsonBody("/found"), equalTo(true));
        }
    }

    /**
     * With system index protection disabled, a plugin subject cannot write to the security index.
     */
    @Test
    public void testPluginCannotUpdateTheSecurityIndexWhenProtectionIsDisabled() {
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            HttpResponse response = client.put("update-on-system-index/" + OPENDISTRO_SECURITY_DEFAULT_CONFIG_INDEX + "/no-such-doc");

            response.assertStatusCode(RestStatus.FORBIDDEN.getStatus());
            assertThat(
                response.getBody(),
                containsString("User [name=plugin:org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin1")
            );
        }
    }
}
