/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlsfls;

import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import org.opensearch.action.bulk.BulkRequestBuilder;
import org.opensearch.common.settings.Settings;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.indices.TermsLookup;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.TestSecurityConfig.IndexPermission;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

/**
 * A search through an alias must return the same documents as a search on the indices behind the alias. The alias
 * {@code al} points to {@code idx_a} and {@code idx_b}; each index has 3 cardiology and 5 oncology documents.
 */
@RunWith(Parameterized.class)
public class DlsAliasTest {
    static final String CARDIOLOGY = """
        {"term": {"dept": "cardiology"}}""";
    static final String ONCOLOGY = """
        {"term": {"dept": "oncology"}}""";

    static final User TERM_RULE_ON_ONE_INDEX = new User("term_rule_on_one_index").roles(
        reader("term_rule_on_idx_a").dls(CARDIOLOGY).on("idx_a"),
        reader("no_rule_on_idx_b").on("idx_b")
    );
    static final User LOOKUP_RULE_AND_TERM_RULE = new User("lookup_rule_and_term_rule").roles(
        reader("lookup_rule_on_idx_a").dls(QueryBuilders.termsLookupQuery("dept", new TermsLookup("lookup", "allowed", "depts")))
            .on("idx_a"),
        reader("term_rule_on_idx_b").dls(ONCOLOGY).on("idx_b")
    );
    static final User RULE_ON_INDEX_PATTERN = new User("rule_on_index_pattern").roles(
        reader("term_rule_on_idx_pattern").dls(CARDIOLOGY).on("idx_*")
    );
    static final User RULE_ON_ALIAS = new User("rule_on_alias").roles(reader("term_rule_on_alias").dls(CARDIOLOGY).on("al"));
    static final User ONLY_ONE_INDEX = new User("only_one_index").roles(reader("term_rule_on_idx_a_only").dls(CARDIOLOGY).on("idx_a"));

    static final User[] USERS = { TERM_RULE_ON_ONE_INDEX, LOOKUP_RULE_AND_TERM_RULE, RULE_ON_INDEX_PATTERN, RULE_ON_ALIAS, ONLY_ONE_INDEX };

    @ClassRule
    public static final LocalCluster FILTER_LEVEL = cluster("filter_level");

    @ClassRule
    public static final LocalCluster ADAPTIVE = cluster("adaptive");

    @Parameters(name = "{0}")
    public static Collection<Object[]> params() {
        return Arrays.asList(new Object[][] { { "filter_level" }, { "adaptive" } });
    }

    private final LocalCluster cluster;

    public DlsAliasTest(String mode) {
        this.cluster = mode.equals("adaptive") ? ADAPTIVE : FILTER_LEVEL;
    }

    static IndexPermission reader(String name) {
        return new Role(name).clusterPermissions("cluster_composite_ops_ro").indexPermissions("read");
    }

    static LocalCluster cluster(String mode) {
        return new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
            .anonymousAuth(false)
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(USERS)
            .nodeSettings(Map.of(ConfigConstants.SECURITY_DLS_MODE, mode))
            .build();
    }

    @BeforeClass
    public static void createIndices() {
        for (LocalCluster cluster : List.of(FILTER_LEVEL, ADAPTIVE)) {
            try (Client client = cluster.getInternalNodeClient()) {
                for (String index : List.of("idx_a", "idx_b")) {
                    createDeptIndex(client, index);
                }
                client.prepareIndex("lookup").setId("allowed").setSource("depts", List.of("cardiology")).setRefreshPolicy(IMMEDIATE).get();
                client.admin().indices().prepareAliases().addAlias(new String[] { "idx_a", "idx_b" }, "al").get();
            }
        }
    }

    /** Creates an index with 3 cardiology and 5 oncology documents. */
    static void createDeptIndex(Client client, String index) {
        client.admin()
            .indices()
            .prepareCreate(index)
            .setSettings(Settings.builder().put("index.number_of_shards", 1).put("index.number_of_replicas", 0))
            .setMapping("dept", "type=keyword")
            .get();
        BulkRequestBuilder bulk = client.prepareBulk().setRefreshPolicy(IMMEDIATE);
        for (int i = 0; i < 3; i++) {
            bulk.add(client.prepareIndex(index).setSource("dept", "cardiology"));
        }
        for (int i = 0; i < 5; i++) {
            bulk.add(client.prepareIndex(index).setSource("dept", "oncology"));
        }
        bulk.get();
    }

    @Test
    public void termRuleOnOneIndex() {
        // idx_a: 3 cardiology; idx_b: all 8
        assertHits(TERM_RULE_ON_ONE_INDEX, "11", "idx_a,idx_b", "al", "al,idx_a", "al*");
    }

    @Test
    public void lookupRuleAndTermRule() {
        // idx_a: 3 cardiology; idx_b: 5 oncology
        assertHits(LOOKUP_RULE_AND_TERM_RULE, "8", "idx_a,idx_b", "al", "al,idx_a", "al*");
    }

    @Test
    public void ruleOnIndexPattern() {
        assertHits(RULE_ON_INDEX_PATTERN, "6", "idx_a,idx_b", "idx_*", "al", "al,idx_a", "al*");
    }

    @Test
    public void ruleOnAlias() {
        assertHits(RULE_ON_ALIAS, "6", "al", "al*");
    }

    @Test
    public void roleOnOnlyOneIndexBehindAlias() {
        assertHits(ONLY_ONE_INDEX, "3", "idx_a");
        assertHits(ONLY_ONE_INDEX, "403", "al", "al,idx_a", "al*", "idx_a,idx_b");
    }

    /** Asserts the hit counts on the cluster of the current DLS mode. */
    private void assertHits(User user, String expected, String... targets) {
        assertHits(cluster, user, expected, targets);
    }

    /**
     * Asserts that a match_all search on each target returns the expected hit count, or the expected status code when
     * the search fails.
     */
    static void assertHits(LocalCluster cluster, User user, String expected, String... targets) {
        Map<String, String> expectedByTarget = new LinkedHashMap<>();
        Map<String, String> actualByTarget = new LinkedHashMap<>();
        try (TestRestClient client = cluster.getRestClient(user)) {
            for (String target : targets) {
                TestRestClient.HttpResponse response = client.postJson(target + "/_search", """
                    {"query": {"match_all": {}}}""");
                expectedByTarget.put(target, expected);
                actualByTarget.put(
                    target,
                    response.getStatusCode() == 200
                        ? response.getTextFromJsonBody("/hits/total/value")
                        : String.valueOf(response.getStatusCode())
                );
            }
        }
        assertThat(actualByTarget, equalTo(expectedByTarget));
    }
}
