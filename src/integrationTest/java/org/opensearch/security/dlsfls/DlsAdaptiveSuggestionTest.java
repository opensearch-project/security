/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlsfls;

import com.carrotsearch.randomizedtesting.RandomizedRunner;
import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;
import static org.junit.Assert.assertEquals;

/**
 * In the default adaptive mode, DLS is enforced at filter level only when a restriction contains a terms lookup query.
 * Suggesters must be rejected in that case, while restrictions enforced at Lucene level keep the completion suggester.
 */
@RunWith(RandomizedRunner.class)
@ThreadLeakScope(ThreadLeakScope.Scope.NONE)
public class DlsAdaptiveSuggestionTest {
    static final String INDEX = "suggestions";
    static final String HIDDEN_NAME = "confidentialname";
    static final String HIDDEN_WORD = "confidentialword";

    static final String LOOKUP_INDEX = "allowed_tenants";

    static final User ADMIN = new User("admin").roles(ALL_ACCESS);
    static final User TERMS_LOOKUP_DLS = new User("terms_lookup_dls").roles(
        new Role("terms_lookup_dls").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls("{\"terms\": {\"tenant\": {\"index\": \"allowed_tenants\",\"id\": \"1\",\"path\": \"tenants\"}}}")
            .on(INDEX)
            .indexPermissions("read")
            .on(LOOKUP_INDEX)
    );
    static final User LUCENE_LEVEL_DLS = new User("lucene_level_dls").roles(
        new Role("lucene_level_dls").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls("{\"term\": {\"tenant\": \"visible\"}}")
            .on(INDEX)
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN, TERMS_LOOKUP_DLS, LUCENE_LEVEL_DLS)
        .build();

    @BeforeClass
    public static void setupData() {
        try (TestRestClient client = cluster.getRestClient(ADMIN)) {
            createSuggestionIndex(client);
            assertEquals(201, client.putJson(LOOKUP_INDEX + "/_doc/1?refresh=true", "{\"tenants\": [\"visible\"]}").getStatusCode());
        }
    }

    @Test
    public void completionSuggestionsAreRejectedForTermsLookupRestrictions() {
        try (TestRestClient client = cluster.getRestClient(TERMS_LOOKUP_DLS)) {
            var response = client.postJson(INDEX + "/_search", completionSuggestion());
            assertEquals(response.getBody(), 403, response.getStatusCode());
            assertThat(response.getBody(), not(containsString(HIDDEN_NAME)));
        }
    }

    @Test
    public void completionSuggestionsRemainAvailableForLuceneLevelRestrictions() {
        try (TestRestClient client = cluster.getRestClient(LUCENE_LEVEL_DLS)) {
            var response = client.postJson(INDEX + "/_search", completionSuggestion());
            assertEquals(response.getBody(), 200, response.getStatusCode());
            assertThat(response.getBody(), not(containsString(HIDDEN_NAME)));
        }
    }

    static void createSuggestionIndex(TestRestClient client) {
        assertEquals(
            200,
            client.putJson(
                INDEX,
                "{\"settings\": {\"number_of_shards\": 1,\"number_of_replicas\": 0},\"mappings\": {\"properties\": {\"tenant\": {\"type\": \"keyword\"},\"title\": {\"type\": \"text\"},\"name\": {\"type\": \"completion\"}}}}"
            ).getStatusCode()
        );
        assertEquals(
            201,
            client.putJson(INDEX + "/_doc/1?refresh=true", "{\"tenant\": \"visible\",\"title\": \"ordinary\",\"name\": \"ordinaryname\"}")
                .getStatusCode()
        );
        assertEquals(
            201,
            client.putJson(
                INDEX + "/_doc/2?refresh=true",
                "{\"tenant\": \"hidden\",\"title\": \"confidentialword\",\"name\": \"confidentialname\"}"
            ).getStatusCode()
        );
    }

    static String completionSuggestion() {
        return "{\"size\": 0,\"suggest\": {\"names\": {\"prefix\": \"confid\",\"completion\": {\"field\": \"name\"}}}}";
    }

    static String termSuggestion() {
        return "{\"size\": 0,\"suggest\": {\"spelling\": {\"text\": \"confidentialwore\",\"term\": {\"field\": \"title\",\"suggest_mode\": \"always\",\"min_doc_freq\": 0,\"max_term_freq\": 1}}}}";
    }

    @Test
    public void termSuggestionsAreRejected() {
        try (TestRestClient client = cluster.getRestClient(TERMS_LOOKUP_DLS)) {
            var response = client.postJson(INDEX + "/_search", termSuggestion());
            assertEquals(response.getBody(), 403, response.getStatusCode());
            assertThat(response.getBody(), not(containsString(HIDDEN_WORD)));
        }
    }

    @Test
    public void multiSearchRejectsTheSuggestionItem() {
        try (TestRestClient client = cluster.getRestClient(TERMS_LOOKUP_DLS)) {
            var response = client.postJson(INDEX + "/_msearch", "{}\n" + completionSuggestion() + "\n");
            assertEquals(response.getBody(), 200, response.getStatusCode());
            assertThat(response.getBody(), containsString("\"status\":403"));
            assertThat(response.getBody(), not(containsString(HIDDEN_NAME)));
        }
    }

    @Test
    public void searchesWithoutSuggestionsStillApplyDls() {
        try (TestRestClient client = cluster.getRestClient(TERMS_LOOKUP_DLS)) {
            var response = client.postJson(INDEX + "/_search", "{\"query\": {\"match_all\": {}}}");
            assertEquals(response.getBody(), 200, response.getStatusCode());
            assertThat(response.getBody(), containsString("ordinaryname"));
            assertThat(response.getBody(), not(containsString(HIDDEN_NAME)));
        }
    }

    @Test
    public void unrestrictedUsersCanStillSuggest() {
        try (TestRestClient client = cluster.getRestClient(ADMIN)) {
            var response = client.postJson(INDEX + "/_search", completionSuggestion());
            assertEquals(response.getBody(), 200, response.getStatusCode());
            assertThat(response.getBody(), containsString(HIDDEN_NAME));
        }
    }
}
