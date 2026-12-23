/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlsfls;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;
import static org.junit.Assert.assertEquals;

public class DlsScoringTest {
    private static final User ADMIN = new User("admin").roles(ALL_ACCESS);
    private static final Role TENANT_A = new Role("tenant_a").clusterPermissions("cluster_composite_ops_ro")
        .indexPermissions("read")
        .dls("""
            {"term":{"tenant":"a"}}
            """)
        .on("docs");
    private static final User SINGLE = new User("single").roles(TENANT_A);
    private static final User OVERLAP = new User("overlap").roles(TENANT_A, new Role("green_in_a").indexPermissions("read").dls("""
        {"bool":{"filter":[{"term":{"tenant":"a"}},{"term":{"color":"green"}}]}}
        """).on("docs"));

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN, SINGLE, OVERLAP)
        .nodeSettings(Map.of(ConfigConstants.SECURITY_DLS_MODE, "lucene_level"))
        .build();

    @BeforeClass
    public static void indexDocuments() {
        try (TestRestClient client = cluster.getRestClient(ADMIN)) {
            assertEquals(200, client.putJson("docs", """
                {
                  "settings":{"number_of_shards":1,"number_of_replicas":0},
                  "mappings":{"properties":{"tenant":{"type":"keyword"},"color":{"type":"keyword"},"body":{"type":"text"}}}
                }
                """).getStatusCode());
            assertEquals(201, client.putJson("docs/_doc/1", """
                {"tenant":"a","color":"red","body":"blue"}
                """).getStatusCode());
            assertEquals(201, client.putJson("docs/_doc/2", """
                {"tenant":"a","color":"green","body":"blue sky yellow green"}
                """).getStatusCode());
            assertEquals(201, client.putJson("docs/_doc/3", """
                {"tenant":"b","color":"green","body":"blue"}
                """).getStatusCode());
            assertEquals(200, client.post("docs/_refresh").getStatusCode());
        }
    }

    @Test
    public void overlappingRolesDoNotBoostMatchingDocuments() {
        for (String type : List.of("query_then_fetch", "dfs_query_then_fetch")) {
            String query = """
                {"query":{"term":{"body":"blue"}}}
                """;
            Map<String, Double> all = scores(ADMIN, type, query);
            assertEquals(Set.of("1", "2", "3"), all.keySet());
            // The second role matches document 2 but grants no additional access.
            Map<String, Double> expected = Map.of("1", all.get("1"), "2", all.get("2"));
            assertEquals(type, expected, scores(SINGLE, type, query));
            assertEquals(type, expected, scores(OVERLAP, type, query));
        }
    }

    @Test
    public void filterOnlyQueryStillScoresZero() {
        assertEquals(Map.of("1", 0.0, "2", 0.0), scores(OVERLAP, "query_then_fetch", """
            {"query":{"bool":{"filter":{"term":{"body":"blue"}}}}}
            """));
    }

    private static Map<String, Double> scores(User user, String type, String query) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            var response = client.postJson("docs/_search?allow_partial_search_results=false&search_type=" + type, query);
            assertEquals(response.getBody(), 200, response.getStatusCode());
            Map<String, Double> scores = new HashMap<>();
            for (var hit : response.bodyAsJsonNode().at("/hits/hits")) {
                scores.put(hit.get("_id").asText(), hit.get("_score").asDouble());
            }
            return scores;
        }
    }
}
