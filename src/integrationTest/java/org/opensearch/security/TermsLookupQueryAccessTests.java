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
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * A user without access to index_b must not be able to use a terms lookup on index_b to filter search results.
 */
public class TermsLookupQueryAccessTests {

    // Can read index_a only
    private static final User USER_A = new User("user_a").roles(
        new Role("index_a_reader").clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").on("index_a")
    );

    // Can read both indices; shows the lookup query itself works
    private static final User USER_AB = new User("user_ab").roles(
        new Role("index_a_b_reader").clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").on("index_a", "index_b")
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(USER_A, USER_AB)
        .build();

    @BeforeClass
    public static void indexDocuments() {
        try (Client client = cluster.getInternalNodeClient()) {
            client.prepareIndex("index_b").setId("1").setSource(Map.of("departments", List.of("eng"))).setRefreshPolicy(IMMEDIATE).get();
            client.prepareIndex("index_a").setId("matching").setSource(Map.of("department", "eng")).setRefreshPolicy(IMMEDIATE).get();
            client.prepareIndex("index_a").setId("not_matching").setSource(Map.of("department", "sales")).setRefreshPolicy(IMMEDIATE).get();
        }
    }

    @Test
    public void userWithAccessToIndexB_getsFilteredResults() {
        try (TestRestClient client = cluster.getRestClient(USER_AB)) {
            HttpResponse response = client.postJson("index_a/_search", termsLookupQuery());

            assertThat(response, isOk());
            assertThat(response.getIntFromJsonBody("/hits/total/value"), equalTo(1));
            assertThat(response.getTextFromJsonBody("/hits/hits/0/_id"), equalTo("matching"));
        }
    }

    @Test
    public void userWithoutAccessToIndexB_isDenied() {
        try (TestRestClient client = cluster.getRestClient(USER_A)) {
            HttpResponse response = client.postJson("index_a/_search", termsLookupQuery());

            // The denied action is the lookup's GET on index_b, not the search on index_a
            assertThat(response, isForbidden("/error/root_cause/0/reason", "no permissions for [indices:data/read/get]"));
        }
    }

    // Search index_a for docs whose department is in index_b/1's "departments" field
    private static SearchSourceBuilder termsLookupQuery() {
        return new SearchSourceBuilder().query(
            QueryBuilders.termsLookupQuery("department", new TermsLookup("index_b", "1", "departments"))
        );
    }
}
