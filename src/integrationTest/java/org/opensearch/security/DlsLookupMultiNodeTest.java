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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * Terms lookups of DLS rules and terms lookups in the query of the user, on a cluster with several data nodes and an
 * index with several shards. Lookups are resolved on the node which coordinates the search, and the lookups of the
 * query of the user are also resolved when the shard requests are rewritten on the data nodes.
 */
public class DlsLookupMultiNodeTest {

    private static final int PUBLIC_DOCUMENTS = 6;

    /** DLS rule: a terms lookup of a document, the user has no permission for the index of the document. */
    private static final User BY_ID = new User("by_id").roles(
        new Role("by_id").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls(QueryBuilders.termsLookupQuery("code", new TermsLookup("allow-index", "allow-doc", "allowed")))
            .on("target-index")
            .indexPermissions("read")
            .dls(QueryBuilders.boolQuery().mustNot(QueryBuilders.idsQuery().addIds("restricted-document")))
            .on("restricted-index")
    );

    /** DLS rule: a terms lookup with a query, the user has no permission for the index of the lookup. */
    private static final User BY_QUERY = new User("by_query").roles(
        new Role("by_query").clusterPermissions("cluster_composite_ops_ro")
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

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.DEFAULT)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(BY_ID, BY_QUERY)
        .build();

    @BeforeClass
    public static void indexDocuments() {
        try (Client client = cluster.getInternalNodeClient()) {
            for (String index : List.of("restricted-index", "target-index", "allow-index", "lookup-index")) {
                client.admin()
                    .indices()
                    .prepareCreate(index)
                    .setSettings(Map.of("index.number_of_shards", 3, "index.number_of_replicas", 0))
                    .setMapping(
                        "{\"properties\": {\"code\": {\"type\": \"keyword\"}, \"allowed\": {\"type\": \"keyword\"},"
                            + " \"kind\": {\"type\": \"keyword\"}, \"other\": {\"type\": \"keyword\"}}}"
                    )
                    .get();
            }
            client.prepareIndex("allow-index")
                .setId("allow-doc")
                .setSource(Map.of("allowed", List.of("value-1", "value-2"), "other", List.of("value-a")))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("lookup-index")
                .setId("policy-1")
                .setSource(Map.of("kind", "policy", "allowed", List.of("value-1", "value-2")))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("lookup-index")
                .setId("other-1")
                .setSource(Map.of("kind", "other", "other", List.of("value-a")))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex("restricted-index")
                .setId("restricted-document")
                .setSource(Map.of("code", List.of("value-b")))
                .setRefreshPolicy(IMMEDIATE)
                .get();
            for (int i = 1; i <= PUBLIC_DOCUMENTS; i++) {
                client.prepareIndex("target-index")
                    .setId("pub" + i)
                    .setSource(Map.of("code", List.of(i % 2 == 0 ? "value-2" : "value-1")))
                    .setRefreshPolicy(IMMEDIATE)
                    .get();
            }
            client.prepareIndex("target-index")
                .setId("restricted-in-target")
                .setSource(Map.of("code", List.of("value-d")))
                .setRefreshPolicy(IMMEDIATE)
                .get();
        }
    }

    private static String excluded(String lookup) {
        return """
            {"size": 20, "explain": true, "query": {"constant_score": {"filter": {"bool": {"must_not": [
              {"terms": {"code": %s}}
            ]}}}}}
            """.formatted(lookup);
    }

    private static String byIdLookup(String index, String id, String path) {
        return "{\"index\": \"%s\", \"id\": \"%s\", \"path\": \"%s\"}".formatted(index, id, path);
    }

    private static String byQueryLookup(String index, String path, String query) {
        return "{\"index\": \"%s\", \"path\": \"%s\", \"query\": %s}".formatted(index, path, query);
    }

    private void assertDlsLookupWorks(User user) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            var response = client.postJson("target-index/_search", "{\"size\": 20}");
            assertThat(response, isOk());
            assertThat(response.bodyAsJsonNode().at("/hits/total/value").asInt(), equalTo(PUBLIC_DOCUMENTS));
            assertThat(response.bodyAsJsonNode().at("/_shards/failed").asInt(), equalTo(0));
            assertThat(response.getBody(), not(containsString("restricted-in-target")));
        }
    }

    @Test
    public void dlsLookupById_works() {
        assertDlsLookupWorks(BY_ID);
    }

    @Test
    public void dlsLookupByQuery_works() {
        assertDlsLookupWorks(BY_QUERY);
    }

    @Test
    public void lookupInQueryById_appliesDlsOfLookupIndex() {
        try (TestRestClient client = cluster.getRestClient(BY_ID)) {
            var response = client.postJson("target-index/_search", excluded(byIdLookup("restricted-index", "restricted-document", "code")));
            assertThat(response, isOk());
            assertThat(response.getBody(), containsString("pub1"));
            assertThat(response.getBody(), not(containsString("value-b")));
        }
    }

    @Test
    public void lookupInQueryByQuery_appliesDlsOfLookupIndex() {
        try (TestRestClient client = cluster.getRestClient(BY_QUERY)) {
            var response = client.postJson(
                "target-index/_search",
                excluded(byQueryLookup("restricted-index", "code", "{\"match_all\": {}}"))
            );
            assertThat(response, isOk());
            assertThat(response.getBody(), containsString("pub1"));
            assertThat(response.getBody(), not(containsString("value-b")));
        }
    }

    @Test
    public void lookupInQueryById_usesPrivilegesOfUser() {
        try (TestRestClient client = cluster.getRestClient(BY_ID)) {
            // A different path of the document of the DLS rule
            var response = client.postJson("target-index/_search", excluded(byIdLookup("allow-index", "allow-doc", "other")));
            assertThat(response, isForbidden());
            assertThat(response.getBody(), not(containsString("value-a")));
        }
    }

    @Test
    public void lookupInQueryById_sameAsDlsLookup_usesPrivilegesOfUser() {
        try (TestRestClient client = cluster.getRestClient(BY_ID)) {
            var response = client.postJson("target-index/_search", excluded(byIdLookup("allow-index", "allow-doc", "allowed")));
            assertThat(response, isForbidden());
            assertThat(response.getBody(), not(containsString("value-1")));
        }
    }

    @Test
    public void lookupInQueryByQuery_usesPrivilegesOfUser() {
        try (TestRestClient client = cluster.getRestClient(BY_QUERY)) {
            var response = client.postJson("target-index/_search", excluded(byQueryLookup("lookup-index", "other", "{\"match_all\": {}}")));
            assertThat(response, isForbidden());
            assertThat(response.getBody(), not(containsString("value-a")));
        }
    }

    @Test
    public void lookupInQueryByQuery_sameAsDlsLookup_usesPrivilegesOfUser() {
        try (TestRestClient client = cluster.getRestClient(BY_QUERY)) {
            var response = client.postJson(
                "target-index/_search",
                excluded(byQueryLookup("lookup-index", "allowed", "{\"term\": {\"kind\": \"policy\"}}"))
            );
            assertThat(response, isForbidden());
            assertThat(response.getBody(), not(containsString("value-1")));
        }
    }
}
