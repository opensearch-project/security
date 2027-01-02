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
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * DLS must apply to the documents that a terms lookup in a search request reads, also if the role of the user uses a
 * terms lookup in its own DLS query for the searched index.
 */
public class DlsLookupRequestScopeTest {

    private static final String PUBLIC_VALUE = "value-1";
    private static final String OTHER_PUBLIC_VALUE = "value-2";
    private static final String RESTRICTED_VALUE_A = "value-a";
    private static final String RESTRICTED_VALUE_B = "value-b";
    private static final String RESTRICTED_VALUE_C = "value-c";

    /**
     * The DLS query of the searched index is a terms lookup of the document allow-index/allow-doc.
     */
    private static Role limitedRole() {
        return new Role("limited").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls(QueryBuilders.termsLookupQuery("code", new TermsLookup("allow-index", "allow-doc", "allowed")))
            .on("target-index")
            .indexPermissions("read")
            .dls(QueryBuilders.boolQuery().mustNot(QueryBuilders.idsQuery().addIds("restricted-document")))
            .on("restricted-index")
            .indexPermissions("read")
            .on("allow-index");
    }

    private static final User LIMITED = new User("limited").roles(limitedRole());

    /**
     * Same as LIMITED, but DLS additionally hides the document which the DLS query of target-index looks up.
     * The lookup of the DLS query itself must keep working.
     */
    private static final User LIMITED_WITH_DLS_ON_LOOKUP_INDEX = new User("limited_dls_lookup").roles(
        new Role("limited_dls_lookup").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls(QueryBuilders.termsLookupQuery("code", new TermsLookup("allow-index", "allow-doc", "allowed")))
            .on("target-index")
            .indexPermissions("read")
            .dls(QueryBuilders.boolQuery().mustNot(QueryBuilders.idsQuery().addIds("allow-doc")))
            .on("allow-index")
    );

    /**
     * Same as LIMITED_WITH_DLS_ON_LOOKUP_INDEX, but the lookup of the DLS query of target-index uses an alias of the index.
     */
    private static final User LIMITED_WITH_LOOKUP_ON_ALIAS = new User("limited_lookup_alias").roles(
        new Role("limited_lookup_alias").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls(QueryBuilders.termsLookupQuery("code", new TermsLookup("allow-alias", "allow-doc", "allowed")))
            .on("target-index")
            .indexPermissions("read")
            .dls(QueryBuilders.boolQuery().mustNot(QueryBuilders.idsQuery().addIds("allow-doc")))
            .on("allow-index")
    );

    /**
     * Same as LIMITED, but FLS removes the field which the lookup of the DLS query of target-index reads.
     */
    private static final User LIMITED_WITH_FLS_ON_LOOKUP_INDEX = new User("limited_fls_lookup").roles(
        new Role("limited_fls_lookup").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls(QueryBuilders.termsLookupQuery("code", new TermsLookup("allow-index", "allow-doc", "allowed")))
            .on("target-index")
            .indexPermissions("read")
            .fls("~allowed")
            .on("allow-index")
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(LIMITED, LIMITED_WITH_DLS_ON_LOOKUP_INDEX, LIMITED_WITH_LOOKUP_ON_ALIAS, LIMITED_WITH_FLS_ON_LOOKUP_INDEX)
        .build();

    @BeforeClass
    public static void indexDocuments() {
        try (Client client = cluster.getInternalNodeClient()) {
            for (String index : List.of("restricted-index", "target-index", "allow-index")) {
                client.admin()
                    .indices()
                    .prepareCreate(index)
                    .setMapping("{\"properties\": {\"code\": {\"type\": \"keyword\"}, \"allowed\": {\"type\": \"keyword\"}}}")
                    .get();
            }
            client.prepareIndex("restricted-index")
                .setId("restricted-document")
                .setSource(Map.of("code", List.of(PUBLIC_VALUE, RESTRICTED_VALUE_A, RESTRICTED_VALUE_B)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("target-index")
                .setId("pub1")
                .setSource(Map.of("code", List.of(PUBLIC_VALUE)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            // Not visible for LIMITED, as its value is not in allow-index/allow-doc
            client.prepareIndex("target-index")
                .setId("pub2")
                .setSource(Map.of("code", List.of(OTHER_PUBLIC_VALUE)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("target-index")
                .setId("restricted-in-target")
                .setSource(Map.of("code", List.of(RESTRICTED_VALUE_C)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.admin().indices().prepareAliases().addAlias("allow-index", "allow-alias").get();
            client.prepareIndex("allow-index")
                .setId("allow-doc")
                .setSource(Map.of("allowed", List.of(PUBLIC_VALUE, OTHER_PUBLIC_VALUE)))
                .setRefreshPolicy(IMMEDIATE)
                .get();
        }
    }

    private static String lookupExcluded(String index, String id) {
        return """
            {"size": 10, "explain": true, "query": {"constant_score": {"filter": {"bool": {"must_not": [
              {"terms": {"code": {"index": "%s", "id": "%s", "path": "code"}}}
            ]}}}}}
            """.formatted(index, id);
    }

    private static String lookupIncluded(String index, String id) {
        return """
            {"size": 10, "query": {"terms": {"code": {"index": "%s", "id": "%s", "path": "code"}}}}
            """.formatted(index, id);
    }

    @Test
    public void preconditions() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            assertThat(client.get("restricted-index/_doc/restricted-document").getStatusCode(), equalTo(404));
            var response = client.get("target-index/_search");
            assertThat(response, isOk());
            assertThat(response.getBody(), containsString("pub1"));
            assertThat(response.getBody(), not(containsString("restricted-in-target")));
        }
    }

    @Test
    public void lookupInQuery_explanationUsesDlsOfLookupIndex() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", lookupExcluded("restricted-index", "restricted-document"));
            assertThat(response, isOk());
            assertThat(response.getBody(), not(containsString(RESTRICTED_VALUE_A)));
            assertThat(response.getBody(), not(containsString(RESTRICTED_VALUE_B)));
            assertThat(response.getBody(), containsString("pub2"));
        }
    }

    @Test
    public void lookupInQuery_appliesDlsOfLookupIndex() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            // pub1 has the value PUBLIC_VALUE, which is also in the restricted document
            var response = client.postJson("target-index/_search", lookupIncluded("restricted-index", "restricted-document"));
            assertThat(response, isOk());
            JsonNode body = response.bodyAsJsonNode();
            assertThat(body.at("/hits/total/value").asInt(), equalTo(0));
        }
    }

    @Test
    public void lookupInQuery_appliesDlsOfSearchedIndex() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", lookupExcluded("target-index", "restricted-in-target"));
            assertThat(response, isOk());
            assertThat(response.getBody(), containsString("pub1"));
            assertThat(response.getBody(), not(containsString(RESTRICTED_VALUE_C)));
        }
    }

    @Test
    public void dlsQueryLookup_stillWorks() {
        try (TestRestClient client = cluster.getRestClient(LIMITED)) {
            var response = client.postJson("target-index/_search", "{\"size\": 10}");
            assertThat(response, isOk());
            JsonNode body = response.bodyAsJsonNode();
            assertThat(body.at("/hits/total/value").asInt(), equalTo(2));
        }
    }

    @Test
    public void dlsQueryLookup_stillWorks_ifDlsHidesTheLookupDocument() {
        try (TestRestClient client = cluster.getRestClient(LIMITED_WITH_DLS_ON_LOOKUP_INDEX)) {
            var response = client.postJson("target-index/_search", "{\"size\": 10}");
            assertThat(response, isOk());
            JsonNode body = response.bodyAsJsonNode();
            assertThat(body.at("/hits/total/value").asInt(), equalTo(2));
        }
    }

    @Test
    public void dlsQueryLookupOnAlias_stillWorks_ifDlsHidesTheLookupDocument() {
        try (TestRestClient client = cluster.getRestClient(LIMITED_WITH_LOOKUP_ON_ALIAS)) {
            var response = client.postJson("target-index/_search", "{\"size\": 10}");
            assertThat(response, isOk());
            assertThat(response.bodyAsJsonNode().at("/hits/total/value").asInt(), equalTo(2));
        }
    }

    @Test
    public void dlsQueryLookup_stillWorks_ifFlsRestrictsTheLookupField() {
        try (TestRestClient client = cluster.getRestClient(LIMITED_WITH_FLS_ON_LOOKUP_INDEX)) {
            var response = client.postJson("target-index/_search", "{\"size\": 10}");
            assertThat(response, isOk());
            assertThat(response.bodyAsJsonNode().at("/hits/total/value").asInt(), equalTo(2));
        }
    }
}
