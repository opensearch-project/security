/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security;

import java.util.List;
import java.util.Map;

import org.apache.http.HttpStatus;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.AuditConfiguration;
import org.opensearch.test.framework.AuditFilters;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;

/**
 * Verifies the new {@link AuditCategory#QUERY_COMPLETED} category round-trips through the audit config
 * REST API: an operator can disable it via {@code disabled_rest_categories} and read the change back.
 * Without {@code QUERY_COMPLETED} in {@code AuditRequestContentValidator.DISABLED_REST_CATEGORIES} the
 * PATCH would be rejected with {@code 400 Invalid REST categories passed in the request}.
 */
public class QueryCompletedAuditConfigApiTest {

    private static final String AUDIT_API = "_plugins/_security/api/audit";

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(USER_ADMIN)
        // restapi admin access for USER_ADMIN's mapped security role so the audit config API is reachable
        .nodeSettings(Map.of(ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED, List.of("user_admin__allaccess")))
        // an audit config document in the index enables the audit config hot-reloading API
        .audit(new AuditConfiguration(true).filters(new AuditFilters().enabledRest(true).enabledTransport(true)))
        .build();

    @Test
    public void queryCompletedCanBeDisabledAndReadBackViaAuditConfigApi() {
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            final String patch = "[{\"op\":\"replace\",\"path\":\"/config/audit/disabled_rest_categories\",\"value\":[\""
                + AuditCategory.QUERY_COMPLETED.name()
                + "\"]}]";
            HttpResponse patchResponse = client.patch(AUDIT_API, patch);
            assertThat(patchResponse.getBody(), patchResponse.getStatusCode(), is(HttpStatus.SC_OK));

            HttpResponse getResponse = client.get(AUDIT_API);
            assertThat(getResponse.getStatusCode(), is(HttpStatus.SC_OK));
            assertThat(getResponse.getBody(), containsString(AuditCategory.QUERY_COMPLETED.name()));
        }
    }

    @Test
    public void enableQueryCompletedCanBeSetAndReadBackViaAuditConfigApi() {
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            final String patch = "[{\"op\":\"add\",\"path\":\"/config/audit/enable_query_completed\",\"value\":true}]";
            HttpResponse patchResponse = client.patch(AUDIT_API, patch);
            assertThat(patchResponse.getBody(), patchResponse.getStatusCode(), is(HttpStatus.SC_OK));

            HttpResponse getResponse = client.get(AUDIT_API);
            assertThat(getResponse.getStatusCode(), is(HttpStatus.SC_OK));
            assertThat(getResponse.getBody(), getResponse.getBooleanFromJsonBody("/config/audit/enable_query_completed"), is(true));
        }
    }
}
