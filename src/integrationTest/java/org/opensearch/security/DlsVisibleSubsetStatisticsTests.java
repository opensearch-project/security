/*
* Copyright OpenSearch Contributors
* SPDX-License-Identifier: Apache-2.0
*
* The OpenSearch Contributors require contributions made to
* this file be licensed under the Apache-2.0 license or a
* compatible open source license.
*
*/
package org.opensearch.security;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.bulk.BulkRequestBuilder;
import org.opensearch.common.settings.Settings;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.indices.TermsLookup;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.not;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.security.support.ConfigConstants.SECURITY_DLS_MODE;
import static org.opensearch.security.support.ConfigConstants.SECURITY_DLS_VISIBLE_SUBSET_STATISTICS;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;

/**
 * Filter-level DLS with {@code plugins.security.dls.visible_subset_statistics}: scores computed over the documents a user
 * may read.
 * <p>
 * The oracle: a term that occurs only in documents DLS hides, plus one readable sample, has a readable document
 * frequency of 1, the same as a term that occurs only in the sample. So the sample scores identically for both terms
 * exactly when statistics are scoped to what the user may read. A second oracle is an index that holds only the readable
 * documents.
 */
public class DlsVisibleSubsetStatisticsTests {

    /** The core feature flag that enables statistics over a declared visible subset. */
    static final String CORE_FEATURE_FLAG = "opensearch.experimental.feature.visible_subset_statistics.enabled";

    static final String INDEX = "dls_stats";
    static final String INDEX_DFS = "dls_stats_dfs";
    static final String INDEX_ROLES = "dls_stats_roles";
    static final String LOOKUP_INDEX = "dls_stats_lookup";
    private static final String ALIAS = "dls_stats_alias";
    /** The documents {@link #CARDIOLOGY_READER} may read in {@link #INDEX}, in an index of their own. */
    static final String INDEX_PHYSICAL = "dls_stats_physical";
    /** The documents {@link #CARDIOLOGY_READER} may read in {@link #INDEX_DFS}, in an index of the same shard count. */
    static final String INDEX_DFS_PHYSICAL = "dls_stats_dfs_physical";
    /** The documents {@link #ONCOLOGY_READER} may read in {@link #INDEX}, in an index of their own. */
    private static final String ONCOLOGY_PHYSICAL = "dls_stats_oncology_physical";
    static final String HIDDEN_TERM = "infarction";
    static final String SAMPLE_ONLY_TERM = "zzqxkjpwvbm";

    static final TestSecurityConfig.User ADMIN = new TestSecurityConfig.User("admin").roles(ALL_ACCESS);

    static final TestSecurityConfig.Role READ_CARDIOLOGY = new TestSecurityConfig.Role("read_cardiology").clusterPermissions(
        "cluster_composite_ops_ro"
    ).indexPermissions("read").dls("{\"term\":{\"dept\":\"cardiology\"}}").on("dls_stats*");

    static final TestSecurityConfig.Role READ_REGION_X = new TestSecurityConfig.Role("read_region_x").clusterPermissions(
        "cluster_composite_ops_ro"
    ).indexPermissions("read").dls("{\"term\":{\"region\":\"x\"}}").on(INDEX_ROLES);

    /** Reads cardiology only. */
    static final TestSecurityConfig.User CARDIOLOGY_READER = new TestSecurityConfig.User("cardiology_reader").roles(READ_CARDIOLOGY);

    /** Reads oncology only, on the same index as {@link #CARDIOLOGY_READER}. */
    static final TestSecurityConfig.User ONCOLOGY_READER = new TestSecurityConfig.User("oncology_reader").roles(
        new TestSecurityConfig.Role("read_oncology").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls("{\"term\":{\"dept\":\"oncology\"}}")
            .on(INDEX)
    );

    /** Reads cardiology through a terms lookup. */
    static final TestSecurityConfig.User LOOKUP_READER = new TestSecurityConfig.User("lookup_reader").roles(
        new TestSecurityConfig.Role("read_cardiology_by_lookup").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls(QueryBuilders.termsLookupQuery("dept", new TermsLookup(LOOKUP_INDEX, "allowed", "depts")))
            .on(INDEX, INDEX_DFS)
    );

    /** Reads cardiology in {@link #INDEX} and every document in {@link #INDEX_DFS}. */
    static final TestSecurityConfig.User ALIAS_READER = new TestSecurityConfig.User("alias_reader").roles(
        new TestSecurityConfig.Role("read_cardiology_in_index").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls("{\"term\":{\"dept\":\"cardiology\"}}")
            .on(INDEX),
        new TestSecurityConfig.Role("read_dfs_index").clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").on(INDEX_DFS)
    );

    /** Holds two DLS roles, so some documents satisfy both restrictions and some only one. */
    static final TestSecurityConfig.User TWO_ROLE_READER = new TestSecurityConfig.User("two_role_reader").roles(
        READ_CARDIOLOGY,
        READ_REGION_X
    );

    @ClassRule
    public static final LocalCluster cluster = cluster("filter_level", true);

    /** A single-node cluster with the given DLS mode and core feature flag, and the users of this class. */
    static LocalCluster cluster(String dlsMode, boolean coreFeature) {
        return new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
            .anonymousAuth(false)
            .nodeSettings(
                Map.of(
                    "plugins.security.restapi.roles_enabled",
                    "[\"" + ALL_ACCESS.getName() + "\"]",
                    SECURITY_DLS_MODE,
                    dlsMode,
                    CORE_FEATURE_FLAG,
                    coreFeature
                )
            )
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(ADMIN, CARDIOLOGY_READER, ONCOLOGY_READER, LOOKUP_READER, ALIAS_READER, TWO_ROLE_READER)
            .build();
    }

    @BeforeClass
    public static void createTestData() {
        createTestData(cluster);
    }

    static void createTestData(LocalCluster cluster) {
        try (Client client = cluster.getInternalNodeClient()) {
            createCorpus(client, INDEX, 1);
            createCorpus(client, INDEX_DFS, 3);
            createReadableCorpus(client, INDEX_PHYSICAL, 1);
            createReadableCorpus(client, INDEX_DFS_PHYSICAL, 3);
            create(client, ONCOLOGY_PHYSICAL, 1);
            BulkRequestBuilder oncology = client.prepareBulk().setRefreshPolicy(IMMEDIATE);
            for (int i = 0; i < 200; i++) {
                oncology.add(client.prepareIndex(ONCOLOGY_PHYSICAL).setSource(hiddenDocument(i)));
            }
            assertThat(oncology.get().hasFailures(), equalTo(false));
            client.prepareIndex(LOOKUP_INDEX).setId("allowed").setSource("depts", List.of("cardiology")).setRefreshPolicy(IMMEDIATE).get();

            create(client, INDEX_ROLES, 1);
            // Identical text, so any score difference comes from the restriction, not BM25.
            client.prepareIndex(INDEX_ROLES)
                .setId("both")
                .setSource("dept", "cardiology", "region", "x", "content", "twin note")
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.prepareIndex(INDEX_ROLES)
                .setId("one")
                .setSource("dept", "cardiology", "region", "y", "content", "twin note")
                .setRefreshPolicy(IMMEDIATE)
                .get();
            client.admin().indices().prepareAliases().addAlias(new String[] { INDEX, INDEX_DFS }, ALIAS).get();
        }
    }

    @After
    public void resetSetting() {
        setVisibleSubsetStatistics(cluster, false);
    }

    @Test
    public void settingOffKeepsTheFilterLevelQuery() {
        // Filter-level DLS adds the search as a MUST clause to the boolean query of the DLS rules.
        String filterLevelQuery = "{\"query\":{\"bool\":{\"must\":{\"match\":{\"content\":\"note\"}},"
            + "\"should\":{\"term\":{\"dept\":\"cardiology\"}},\"minimum_should_match\":1}}}";
        for (String target : new String[] { INDEX, INDEX_DFS + "?search_type=dfs_query_then_fetch" }) {
            assertThat(
                target,
                scoresById(search(cluster, CARDIOLOGY_READER, target, "{\"size\":30,\"query\":{\"match\":{\"content\":\"note\"}}}")),
                equalTo(scoresById(search(cluster, ADMIN, target, filterLevelQuery.replaceFirst("\\{", "{\"size\":30,"))))
            );
        }
    }

    @Test
    public void settingOnScopesStatisticsToReadableDocuments() {
        assertThat(
            "control: without the setting, statistics cover the whole shard",
            bm25SampleScore(cluster, INDEX, HIDDEN_TERM, false),
            not(closeTo(bm25SampleScore(cluster, INDEX, SAMPLE_ONLY_TERM, false), 0.0001))
        );
        setVisibleSubsetStatistics(cluster, true);
        assertThat(
            bm25SampleScore(cluster, INDEX, HIDDEN_TERM, false),
            closeTo(bm25SampleScore(cluster, INDEX, SAMPLE_ONLY_TERM, false), 0.0001)
        );
    }

    @Test
    public void settingOnScopesStatisticsUnderDfsAcrossShards() {
        assertThat(
            "control: without the setting, dfs aggregates whole-shard statistics",
            bm25SampleScore(cluster, INDEX_DFS, HIDDEN_TERM, true),
            not(closeTo(bm25SampleScore(cluster, INDEX_DFS, SAMPLE_ONLY_TERM, true), 0.0001))
        );
        setVisibleSubsetStatistics(cluster, true);
        assertThat(
            bm25SampleScore(cluster, INDEX_DFS, HIDDEN_TERM, true),
            closeTo(bm25SampleScore(cluster, INDEX_DFS, SAMPLE_ONLY_TERM, true), 0.0001)
        );
    }

    @Test
    public void settingOnScoresAsAnIndexOfOnlyTheReadableDocuments() {
        assertThat(
            "control: without the setting, statistics cover the whole shard",
            bm25SampleScore(cluster, INDEX, HIDDEN_TERM, false),
            not(closeTo(physicalScore(cluster, INDEX_PHYSICAL, HIDDEN_TERM, false), 0.0001))
        );
        setVisibleSubsetStatistics(cluster, true);
        for (TestSecurityConfig.User user : new TestSecurityConfig.User[] { CARDIOLOGY_READER, LOOKUP_READER }) {
            for (String term : new String[] { HIDDEN_TERM, SAMPLE_ONLY_TERM }) {
                assertThat(
                    user.getName() + " " + term,
                    sampleScore(cluster, user, INDEX, term, false),
                    closeTo(physicalScore(cluster, INDEX_PHYSICAL, term, false), 0.0001)
                );
                assertThat(
                    user.getName() + " " + term + " with dfs over three shards",
                    sampleScore(cluster, user, INDEX_DFS, term, true),
                    closeTo(physicalScore(cluster, INDEX_DFS_PHYSICAL, term, true), 0.0001)
                );
            }
        }
    }

    @Test
    public void settingOnScoresEachUserOverTheDocumentsThatUserMayRead() {
        assertThat(
            "control: without the setting, statistics cover the whole shard",
            topScore(search(cluster, ONCOLOGY_READER, INDEX, matchQuery(HIDDEN_TERM)), 200),
            not(closeTo(topScore(search(cluster, ADMIN, ONCOLOGY_PHYSICAL, matchQuery(HIDDEN_TERM)), 200), 0.0001))
        );
        setVisibleSubsetStatistics(cluster, true);
        double oncologyExpected = topScore(search(cluster, ADMIN, ONCOLOGY_PHYSICAL, matchQuery(HIDDEN_TERM)), 200);
        double cardiologyExpected = physicalScore(cluster, INDEX_PHYSICAL, HIDDEN_TERM, false);
        // Alternate the users, so that statistics computed for one user are never served to the other.
        for (int i = 0; i < 2; i++) {
            assertThat(topScore(search(cluster, ONCOLOGY_READER, INDEX, matchQuery(HIDDEN_TERM)), 200), closeTo(oncologyExpected, 0.0001));
            assertThat(bm25SampleScore(cluster, INDEX, HIDDEN_TERM, false), closeTo(cardiologyExpected, 0.0001));
        }
    }

    @Test
    public void settingOnStopsTheRestrictionAddingToTheScore() {
        Map<String, Double> off = scoresById(
            search(cluster, TWO_ROLE_READER, INDEX_ROLES, "{\"query\":{\"match\":{\"content\":\"twin\"}}}")
        );
        assertThat("control: each matching role adds to the score", off.get("both") - off.get("one"), greaterThan(0.0001));

        setVisibleSubsetStatistics(cluster, true);
        Map<String, Double> on = scoresById(
            search(cluster, TWO_ROLE_READER, INDEX_ROLES, "{\"query\":{\"match\":{\"content\":\"twin\"}}}")
        );
        assertThat("expected BM25, not a constant score", on.get("both"), not(closeTo(1.0, 0.0001)));
        assertThat(on.get("both"), equalTo(on.get("one")));
    }

    @Test
    public void settingOnScopesStatisticsWhenSearchingSeveralIndices() {
        setVisibleSubsetStatistics(cluster, true);
        String indices = INDEX + "," + INDEX_ROLES;
        assertThat(
            bm25SampleScore(cluster, indices, HIDDEN_TERM, false),
            closeTo(bm25SampleScore(cluster, indices, SAMPLE_ONLY_TERM, false), 0.0001)
        );
    }

    @Test
    public void settingOnKeepsTheDocumentsOfAnAliasOverIndicesWithDifferentRules() {
        // 21 cardiology documents in INDEX and all 221 documents in INDEX_DFS.
        assertThat(hits(search(cluster, ALIAS_READER, ALIAS, "{\"query\":{\"match_all\":{}}}")), equalTo(242));
        setVisibleSubsetStatistics(cluster, true);
        assertThat(hits(search(cluster, ALIAS_READER, ALIAS, "{\"query\":{\"match_all\":{}}}")), equalTo(242));
    }

    @Test
    public void settingOnKeepsWholeShardStatisticsThroughAFilteredStatsAlias() {
        String index = "dls_stats_aliased";
        String alias = "dls_stats_filtered_alias";
        try (Client client = cluster.getInternalNodeClient()) {
            createCorpus(client, index, 1);
            try {
                client.admin()
                    .indices()
                    .prepareAliases()
                    .addAliasAction(
                        IndicesAliasesRequest.AliasActions.add()
                            .index(index)
                            .alias(alias)
                            .filter(QueryBuilders.termQuery("dept", "cardiology"))
                            .scoringMode("filtered_stats")
                    )
                    .get();
            } catch (IllegalArgumentException e) {
                Assume.assumeNoException("this core has no filtered_stats alias scoring mode", e);
            }
        }
        double off = bm25SampleScore(cluster, alias, HIDDEN_TERM, false);
        setVisibleSubsetStatistics(cluster, true);
        // The alias declares its own subset, so DLS adds none: the search succeeds and scores as with the setting off.
        assertThat(bm25SampleScore(cluster, alias, HIDDEN_TERM, false), equalTo(off));
        assertThat(hits(search(cluster, CARDIOLOGY_READER, alias, "{\"query\":{\"match_all\":{}}}")), equalTo(21));
    }

    static String matchQuery(String term) {
        return "{\"query\":{\"match\":{\"content\":\"" + term + "\"}}}";
    }

    /** Runs a search as {@code user}; {@code target} is the index and any URL parameters. */
    static TestRestClient.HttpResponse search(LocalCluster cluster, TestSecurityConfig.User user, String target, String body) {
        int params = target.indexOf('?') < 0 ? target.length() : target.indexOf('?');
        String path = target.substring(0, params) + "/_search" + target.substring(params);
        try (TestRestClient client = cluster.getRestClient(user)) {
            TestRestClient.HttpResponse response = client.postJson(path, body);
            response.assertStatusCode(200);
            assertThat(response.getBody(), response.getTextFromJsonBody("/_shards/failed"), equalTo("0"));
            return response;
        }
    }

    static int hits(TestRestClient.HttpResponse response) {
        return Integer.parseInt(response.getTextFromJsonBody("/hits/total/value"));
    }

    /** Score of the first hit of a search that must find {@code expectedHits} documents. */
    static double topScore(TestRestClient.HttpResponse response, int expectedHits) {
        assertThat(hits(response), equalTo(expectedHits));
        return Double.parseDouble(response.getTextFromJsonBody("/hits/hits/0/_score"));
    }

    /** Score of the sample holding {@code term} in an index that holds only readable documents, searching as admin. */
    static double physicalScore(LocalCluster cluster, String index, String term, boolean dfs) {
        return topScore(search(cluster, ADMIN, index + (dfs ? "?search_type=dfs_query_then_fetch" : ""), matchQuery(term)), 1);
    }

    /** Score of the single readable sample that holds {@code term}, searching as {@code user}. */
    static double sampleScore(LocalCluster cluster, TestSecurityConfig.User user, String index, String term, boolean dfs) {
        // Still restricted: only the readable sample holds either term.
        return topScore(search(cluster, user, index + (dfs ? "?search_type=dfs_query_then_fetch" : ""), matchQuery(term)), 1);
    }

    /** As {@link #sampleScore} for {@link #CARDIOLOGY_READER}, whose score must be BM25 rather than a constant score. */
    static double bm25SampleScore(LocalCluster cluster, String index, String term, boolean dfs) {
        double score = sampleScore(cluster, CARDIOLOGY_READER, index, term, dfs);
        assertThat("expected BM25, not a constant score", score, not(closeTo(1.0, 0.0001)));
        return score;
    }

    static Map<String, Double> scoresById(TestRestClient.HttpResponse response) {
        Map<String, Double> scores = new HashMap<>();
        int hits = Math.min(hits(response), 30);
        for (int i = 0; i < hits; i++) {
            scores.put(
                response.getTextFromJsonBody("/hits/hits/" + i + "/_id"),
                Double.parseDouble(response.getTextFromJsonBody("/hits/hits/" + i + "/_score"))
            );
        }
        return scores;
    }

    static void setVisibleSubsetStatistics(LocalCluster cluster, boolean enabled) {
        try (TestRestClient client = cluster.getRestClient(ADMIN)) {
            client.putJson("_cluster/settings", "{\"persistent\":{\"" + SECURITY_DLS_VISIBLE_SUBSET_STATISTICS + "\":" + enabled + "}}")
                .assertStatusCode(200);
        }
    }

    /** Hidden documents carrying {@link #HIDDEN_TERM}, readable filler, and one readable sample holding both terms. */
    static void createCorpus(Client client, String index, int shards) {
        create(client, index, shards);
        BulkRequestBuilder bulk = client.prepareBulk().setRefreshPolicy(IMMEDIATE);
        for (int i = 0; i < 200; i++) {
            bulk.add(client.prepareIndex(index).setSource(hiddenDocument(i)));
        }
        addReadable(bulk, client, index);
        assertThat(bulk.get().hasFailures(), equalTo(false));
    }

    private static Map<String, Object> hiddenDocument(int i) {
        return Map.of("dept", "oncology", "region", "z", "content", "filler " + HIDDEN_TERM + " n" + i);
    }

    /** The readable documents of {@link #createCorpus}: 20 notes and the sample. */
    static void createReadableCorpus(Client client, String index, int shards) {
        create(client, index, shards);
        BulkRequestBuilder bulk = client.prepareBulk().setRefreshPolicy(IMMEDIATE);
        addReadable(bulk, client, index);
        assertThat(bulk.get().hasFailures(), equalTo(false));
    }

    private static void addReadable(BulkRequestBuilder bulk, Client client, String index) {
        for (int i = 0; i < 20; i++) {
            bulk.add(client.prepareIndex(index).setSource("dept", "cardiology", "region", "z", "content", "cardio note " + i));
        }
        bulk.add(
            client.prepareIndex(index)
                .setSource("dept", "cardiology", "region", "z", "content", "sample " + HIDDEN_TERM + " " + SAMPLE_ONLY_TERM)
        );
    }

    private static void create(Client client, String index, int shards) {
        client.admin()
            .indices()
            .prepareCreate(index)
            .setSettings(Settings.builder().put("index.number_of_shards", shards).put("index.number_of_replicas", 0))
            .setMapping("dept", "type=keyword", "region", "type=keyword", "content", "type=text")
            .get();
    }
}
