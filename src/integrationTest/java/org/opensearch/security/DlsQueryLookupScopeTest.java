/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security;

import java.util.List;
import java.util.Map;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.index.query.QueryBuilders;
import org.opensearch.indices.TermsLookup;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.transport.client.Client;

import tools.jackson.databind.JsonNode;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * Terms lookups with a query in a search request are evaluated with the privileges and DLS of the user, also if the
 * DLS query of the role uses a terms lookup with a query on the same index.
 */
public class DlsQueryLookupScopeTest {

    private static final String VALUE_1 = "value-1";
    private static final String VALUE_2 = "value-2";
    private static final String RESTRICTED_VALUE_A = "value-a";
    private static final String RESTRICTED_VALUE_B = "value-b";
    private static final String RESTRICTED_VALUE_C = "value-c";

    /**
     * The DLS query of target-index looks up the values of the documents of lookup-index with kind=policy. The user has
     * no privileges for lookup-index.
     */
    private static final User LIMITED = new User("limited").roles(
        new Role("limited").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read", "indices:monitor/settings/get")
            .dls(
                QueryBuilders.termsLookupQuery(
                    "code",
                    new TermsLookup("lookup-index", null, "allowed", QueryBuilders.termQuery("kind", "policy"))
                )
            )
            .on("target-index")
            .indexPermissions("read", "indices:monitor/settings/get")
            .dls(QueryBuilders.boolQuery().mustNot(QueryBuilders.idsQuery().addIds("restricted-document")))
            .on("restricted-index")
    );

    /**
     * Same DLS query for target-index, but the user can read lookup-index without the field which the terms lookup of
     * the DLS query reads.
     */
    private static final User LIMITED_WITH_FLS_ON_LOOKUP_INDEX = new User("limited_fls_lookup").roles(
        new Role("limited_fls_lookup").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read", "indices:monitor/settings/get")
            .dls(
                QueryBuilders.termsLookupQuery(
                    "code",
                    new TermsLookup("lookup-index", null, "allowed", QueryBuilders.termQuery("kind", "policy"))
                )
            )
            .on("target-index")
            .indexPermissions("read", "indices:monitor/settings/get")
            .fls("~allowed")
            .on("lookup-index")
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(LIMITED, LIMITED_WITH_FLS_ON_LOOKUP_INDEX)
        .build();

    @BeforeClass
    public static void indexDocuments() {
        try (Client client = cluster.getInternalNodeClient()) {
            for (String index : List.of("restricted-index", "target-index", "lookup-index")) {
                client.admin()
                    .indices()
                    .prepareCreate(index)
                    .setSettings(Map.of("index.number_of_shards", 2))
                    .setMapping(
                        "{\"properties\": {\"code\": {\"type\": \"keyword\"}, \"allowed\": {\"type\": \"keyword\"},"
                            + " \"kind\": {\"type\": \"keyword\"}, \"other\": {\"type\": \"keyword\"},"
                            + " \"label\": {\"type\": \"keyword\"}}}"
                    )
                    .get();
            }
            client.prepareIndex("lookup-index")
                .setId("policy-1")
                .setSource(Map.of("kind", "policy", "allowed", List.of(VALUE_1, VALUE_2)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("lookup-index")
                .setId("other-1")
                .setSource(Map.of("kind", "other", "other", List.of(RESTRICTED_VALUE_A)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("restricted-index")
                .setId("restricted-document")
                .setSource(Map.of("code", List.of(RESTRICTED_VALUE_B)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("target-index")
                .setId("pub1")
                .setSource(Map.of("code", List.of(VALUE_1), "label", "label-1"))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("target-index")
                .setId("pub2")
                .setSource(Map.of("code", List.of(VALUE_2), "label", "label-2"))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("target-index")
                .setId("restricted-in-target")
                .setSource(Map.of("code", List.of("value-d"), "label", RESTRICTED_VALUE_C))
                .setRefreshPolicy(IMMEDIATE)
                .get();
        }
    }

    private static String queryLookupExcluded(String index, String path) {
        return """
            {"size": 10, "explain": true, "query": {"constant_score": {"filter": {"bool": {"must_not": [
              {"terms": {"code": {"index": "%s", "path": "%s", "query": {"match_all": {}}}}}
            ]}}}}}
            """.formatted(index, path);
    }

    @Test
    public void preconditions() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            assertThat(client.get("lookup-index/_search").getStatusCode(), equalTo(403));
            var response = client.get("target-index/_search");
            assertThat(response, isOk());
            JsonNode body = response.bodyAsJsonNode();
            assertThat(body.at("/hits/total/value").asInt(), equalTo(2));
            assertThat(response.getBody(), not(containsString("restricted-in-target")));
        }
    }

    @Test
    public void queryLookupInQuery_usesPrivilegesOfUser() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", queryLookupExcluded("lookup-index", "other"));
            assertThat(response.getStatusCode(), equalTo(403));
            assertThat(response.getBody(), not(containsString(RESTRICTED_VALUE_A)));
        }
    }

    /**
     * A lookup of the query of the user which is identical to the lookup of the DLS rule is evaluated like any other lookup
     * of the user, so the user needs privileges for the index.
     */
    @Test
    public void queryLookupInQuery_identicalToDlsLookup_usesPrivilegesOfUser() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", """
                {"size": 10, "explain": true, "query": {"constant_score": {"filter": {"bool": {"must_not": [
                  {"terms": {"code": {"index": "lookup-index", "path": "allowed", "query": {"term": {"kind": "policy"}}}}}
                ]}}}}}
                """);
            assertThat(response.getStatusCode(), equalTo(403));
            assertThat(response.getBody(), not(containsString(VALUE_1)));
        }
    }

    @Test
    public void queryLookupInQuery_appliesDlsOfLookupIndex() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", queryLookupExcluded("restricted-index", "code"));
            assertThat(response, isOk());
            assertThat(response.getBody(), containsString("pub1"));
            assertThat(response.getBody(), not(containsString(RESTRICTED_VALUE_B)));
        }
    }

    /**
     * The searched index has a DLS rule with a terms lookup, which cannot be resolved for a lookup issued by the query of
     * the user. The request is rejected, as the DLS rule of the searched index cannot be resolved for it.
     */
    @Test
    public void queryLookupInQuery_onIndexWithLookupInDls_isRejected() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", queryLookupExcluded("target-index", "label"));
            assertThat(response, isForbidden());
            assertThat(response.getBody(), not(containsString(RESTRICTED_VALUE_C)));
        }
    }

    @Test
    public void dlsQueryLookup_stillWorks() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", "{\"size\": 10}");
            assertThat(response, isOk());
            assertThat(response.bodyAsJsonNode().at("/hits/total/value").asInt(), equalTo(2));
        }
    }

    @Test
    public void dlsQueryLookup_stillWorks_ifFlsHidesTheLookupField() {
        try (TestRestClient client = cluster.getRestClient(LIMITED_WITH_FLS_ON_LOOKUP_INDEX)) {
            var response = client.postJson("target-index/_search", "{\"size\": 10}");
            assertThat(response, isOk());
            assertThat(response.bodyAsJsonNode().at("/hits/total/value").asInt(), equalTo(2));
        }
    }

    @Test
    public void queryLookupInQuery_appliesFlsOfLookupIndex() {
        try (TestRestClient client = cluster.getRestClient(LIMITED_WITH_FLS_ON_LOOKUP_INDEX)) {
            var response = client.postJson("target-index/_search", """
                {"size": 10, "explain": true, "query": {"constant_score": {"filter": {"bool": {"must_not": [
                  {"terms": {"code": {"index": "lookup-index", "path": "allowed", "query": {"match_all": {}}}}}
                ]}}}}}
                """);
            assertThat(response, isOk());
            // The values of the field restricted by FLS are not looked up, so no document is excluded
            assertThat(response.bodyAsJsonNode().at("/hits/total/value").asInt(), equalTo(2));
        }
    }
}
