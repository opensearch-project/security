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

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;

import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.bulk.BulkRequestBuilder;
import org.opensearch.common.settings.Settings;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.indices.TermsLookup;
import org.opensearch.search.internal.AliasFilter;
import org.opensearch.security.configuration.DlsFlsValveImpl;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.log.LogsRule;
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

    static final String INDEX = "dls_stats";
    static final String INDEX_DFS = "dls_stats_dfs";
    static final String INDEX_ROLES = "dls_stats_roles";
    static final String LOOKUP_INDEX = "dls_stats_lookup";
    /** The documents {@link #CARDIOLOGY_READER} may read in {@link #INDEX}, in an index of their own. */
    static final String INDEX_PHYSICAL = "dls_stats_physical";
    /** The documents {@link #CARDIOLOGY_READER} may read in {@link #INDEX_DFS}, in an index of the same shard count. */
    static final String INDEX_DFS_PHYSICAL = "dls_stats_dfs_physical";
    /** The documents {@link #ONCOLOGY_READER} may read in {@link #INDEX}, in an index of their own. */
    private static final String ONCOLOGY_PHYSICAL = "dls_stats_oncology_physical";
    static final String HIDDEN_TERM = "infarction";
    static final String SAMPLE_ONLY_TERM = "zzqxkjpwvbm";
    /** The number of oncology documents, which hold {@link #HIDDEN_TERM}, in each index that has them. */
    private static final int HIDDEN_DOCUMENTS = 200;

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

    /** Holds two DLS roles, so some documents satisfy both restrictions and some only one. */
    static final TestSecurityConfig.User TWO_ROLE_READER = new TestSecurityConfig.User("two_role_reader").roles(
        READ_CARDIOLOGY,
        READ_REGION_X
    );

    /** Whether this core has the {@code filtered_stats} alias scoring mode. */
    private static final boolean FILTERED_STATS_ALIASES = Arrays.stream(AliasFilter.ScoringMode.values())
        .anyMatch(mode -> "filtered_stats".equals(mode.value()));

    @ClassRule
    public static final LocalCluster cluster = cluster("filter_level", true);

    @Rule
    public LogsRule logsRule = new LogsRule("org.opensearch.security.configuration.DlsFilterLevelActionHandler");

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
                    DlsFlsValveImpl.VISIBLE_SUBSET_STATISTICS_FEATURE_FLAG,
                    coreFeature
                )
            )
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(ADMIN, CARDIOLOGY_READER, ONCOLOGY_READER, LOOKUP_READER, TWO_ROLE_READER)
            .build();
    }

    @BeforeClass
    public static void createTestData() {
        createTestData(cluster);
    }

    static void createTestData(LocalCluster cluster) {
        try (Client client = cluster.getInternalNodeClient()) {
            createIndex(client, INDEX, 1, true, true);
            createIndex(client, INDEX_DFS, 3, true, true);
            createIndex(client, INDEX_PHYSICAL, 1, false, true);
            createIndex(client, INDEX_DFS_PHYSICAL, 3, false, true);
            createIndex(client, ONCOLOGY_PHYSICAL, 1, true, false);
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
            topScore(search(cluster, ONCOLOGY_READER, INDEX, matchQuery(HIDDEN_TERM)), HIDDEN_DOCUMENTS),
            not(closeTo(topScore(search(cluster, ADMIN, ONCOLOGY_PHYSICAL, matchQuery(HIDDEN_TERM)), HIDDEN_DOCUMENTS), 0.0001))
        );
        setVisibleSubsetStatistics(cluster, true);
        double oncologyExpected = topScore(search(cluster, ADMIN, ONCOLOGY_PHYSICAL, matchQuery(HIDDEN_TERM)), HIDDEN_DOCUMENTS);
        double cardiologyExpected = physicalScore(cluster, INDEX_PHYSICAL, HIDDEN_TERM, false);
        // Alternate the users, so that statistics computed for one user are never served to the other.
        for (int i = 0; i < 2; i++) {
            assertThat(
                topScore(search(cluster, ONCOLOGY_READER, INDEX, matchQuery(HIDDEN_TERM)), HIDDEN_DOCUMENTS),
                closeTo(oncologyExpected, 0.0001)
            );
            assertThat(bm25SampleScore(cluster, INDEX, HIDDEN_TERM, false), closeTo(cardiologyExpected, 0.0001));
        }
    }

    @Test
    public void settingOnStopsTheRestrictionAddingToTheScore() {
        Map<String, Double> off = scoresById(search(cluster, TWO_ROLE_READER, INDEX_ROLES, matchQuery("twin")));
        assertThat("control: each matching role adds to the score", off.get("both") - off.get("one"), greaterThan(0.0001));

        setVisibleSubsetStatistics(cluster, true);
        Map<String, Double> on = scoresById(search(cluster, TWO_ROLE_READER, INDEX_ROLES, matchQuery("twin")));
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
    public void settingOnKeepsTheStatisticsOfAFilteredStatsAliasWiderThanTheDlsRule() {
        Assume.assumeTrue("this core has no filtered_stats alias scoring mode", FILTERED_STATS_ALIASES);
        String index = "dls_stats_aliased";
        String alias = "dls_stats_wide_alias";
        createIndexWithWideFilteredStatsAlias(index, alias);
        double off = bm25SampleScore(cluster, alias, HIDDEN_TERM, false);
        double indexOff = scoreIn(search(cluster, CARDIOLOGY_READER, alias + "," + INDEX, matchQuery(HIDDEN_TERM)), INDEX);
        setVisibleSubsetStatistics(cluster, true);
        // DLS declares no subset through the alias: the statistics cover the alias filter, which admits hidden documents.
        assertThat(bm25SampleScore(cluster, alias, HIDDEN_TERM, false), equalTo(off));
        assertThat(off, not(closeTo(physicalScore(cluster, INDEX_PHYSICAL, HIDDEN_TERM, false), 0.0001)));
        assertThat(hits(search(cluster, CARDIOLOGY_READER, alias, "{\"query\":{\"match_all\":{}}}")), equalTo(21));
        logsRule.assertThatContain("the search reaches an index through a filtered_stats alias");
        // All shards of a search share its query, so the other indices of a search through the alias keep whole-shard statistics.
        assertThat(scoreIn(search(cluster, CARDIOLOGY_READER, alias + "," + INDEX, matchQuery(HIDDEN_TERM)), INDEX), equalTo(indexOff));
        // A search that names the index has no alias filter, so DLS declares the subset.
        assertThat(
            bm25SampleScore(cluster, index, HIDDEN_TERM, false),
            closeTo(bm25SampleScore(cluster, index, SAMPLE_ONLY_TERM, false), 0.0001)
        );
    }

    @Test
    public void settingOnSearchesAPointInTimeOfAFilteredStatsAlias() {
        Assume.assumeTrue("this core has no filtered_stats alias scoring mode", FILTERED_STATS_ALIASES);
        String index = "dls_stats_pit_aliased";
        String alias = "dls_stats_pit_alias";
        createIndexWithWideFilteredStatsAlias(index, alias);
        String pointInTime = createPointInTime(alias);
        Map<String, Double> off = scoresById(searchPointInTime(CARDIOLOGY_READER, pointInTime, matchQuery(HIDDEN_TERM)));
        assertThat(off.size(), equalTo(1));
        setVisibleSubsetStatistics(cluster, true);
        // Core declares the alias filter stored in the point in time, so DLS declares no second subset.
        assertThat(scoresById(searchPointInTime(CARDIOLOGY_READER, pointInTime, matchQuery(HIDDEN_TERM))), equalTo(off));
        logsRule.assertThatContain("the point in time is on a filtered_stats alias");
    }

    @Test
    public void settingOnScopesStatisticsOfAPointInTimeOfAnIndex() {
        String pointInTime = createPointInTime(INDEX);
        assertThat(
            "control: without the setting, statistics cover the whole shard",
            pointInTimeSampleScore(pointInTime, HIDDEN_TERM),
            not(closeTo(pointInTimeSampleScore(pointInTime, SAMPLE_ONLY_TERM), 0.0001))
        );
        setVisibleSubsetStatistics(cluster, true);
        assertThat(
            pointInTimeSampleScore(pointInTime, HIDDEN_TERM),
            closeTo(pointInTimeSampleScore(pointInTime, SAMPLE_ONLY_TERM), 0.0001)
        );
    }

    /**
     * Creates {@code index} with the hidden and readable documents, and {@code alias} on it with the {@code filtered_stats}
     * scoring mode and a filter that admits the hidden documents as well as the readable ones.
     */
    private static void createIndexWithWideFilteredStatsAlias(String index, String alias) {
        try (Client client = cluster.getInternalNodeClient()) {
            createIndex(client, index, 1, true, true);
            client.admin()
                .indices()
                .prepareAliases()
                .addAliasAction(
                    IndicesAliasesRequest.AliasActions.add()
                        .index(index)
                        .alias(alias)
                        .filter(QueryBuilders.termsQuery("dept", "cardiology", "oncology"))
                        .scoringMode("filtered_stats")
                )
                .get();
        }
    }

    /** Creates a point in time of {@code target} as admin and returns its id. */
    private static String createPointInTime(String target) {
        try (TestRestClient client = cluster.getRestClient(ADMIN)) {
            TestRestClient.HttpResponse response = client.post(target + "/_search/point_in_time?keep_alive=1m");
            response.assertStatusCode(200);
            return response.getTextFromJsonBody("/pit_id");
        }
    }

    /** Searches the point in time {@code id} as {@code user}; {@code body} is a search body without a point in time. */
    private static TestRestClient.HttpResponse searchPointInTime(TestSecurityConfig.User user, String id, String body) {
        return post(cluster, user, "_search", "{\"pit\":{\"id\":\"" + id + "\"}," + body.substring(1));
    }

    /** As {@link #bm25SampleScore}, for a search of the point in time {@code id}. */
    private static double pointInTimeSampleScore(String id, String term) {
        return assertBm25(topScore(searchPointInTime(CARDIOLOGY_READER, id, matchQuery(term)), 1));
    }

    /** Score of the only hit from {@code index}. */
    private static double scoreIn(TestRestClient.HttpResponse response, String index) {
        Double score = null;
        for (int i = 0; i < hits(response); i++) {
            if (index.equals(response.getTextFromJsonBody("/hits/hits/" + i + "/_index"))) {
                assertThat("one hit from " + index, score, equalTo(null));
                score = response.getDoubleFromJsonBody("/hits/hits/" + i + "/_score");
            }
        }
        assertThat("a hit from " + index, score, not(equalTo(null)));
        return score;
    }

    static String matchQuery(String term) {
        return "{\"query\":{\"match\":{\"content\":\"" + term + "\"}}}";
    }

    /** Runs a search as {@code user}; {@code target} is the index and any URL parameters. */
    static TestRestClient.HttpResponse search(LocalCluster cluster, TestSecurityConfig.User user, String target, String body) {
        int params = target.indexOf('?') < 0 ? target.length() : target.indexOf('?');
        return post(cluster, user, target.substring(0, params) + "/_search" + target.substring(params), body);
    }

    /** Posts a search to {@code path} as {@code user} and checks that every shard succeeds. */
    private static TestRestClient.HttpResponse post(LocalCluster cluster, TestSecurityConfig.User user, String path, String body) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            TestRestClient.HttpResponse response = client.postJson(path, body);
            response.assertStatusCode(200);
            assertThat(response.getBody(), response.getTextFromJsonBody("/_shards/failed"), equalTo("0"));
            return response;
        }
    }

    static int hits(TestRestClient.HttpResponse response) {
        return response.getIntFromJsonBody("/hits/total/value");
    }

    /** Score of the first hit of a search that must find {@code expectedHits} documents. */
    static double topScore(TestRestClient.HttpResponse response, int expectedHits) {
        assertThat(hits(response), equalTo(expectedHits));
        return response.getDoubleFromJsonBody("/hits/hits/0/_score");
    }

    /** Score of the sample holding {@code term} in an index that holds only readable documents, searching as admin. */
    static double physicalScore(LocalCluster cluster, String index, String term, boolean dfs) {
        return sampleScore(cluster, ADMIN, index, term, dfs);
    }

    /** Score of the single readable sample that holds {@code term}, searching as {@code user}. */
    static double sampleScore(LocalCluster cluster, TestSecurityConfig.User user, String index, String term, boolean dfs) {
        // Still restricted: only the readable sample holds either term.
        return topScore(search(cluster, user, index + (dfs ? "?search_type=dfs_query_then_fetch" : ""), matchQuery(term)), 1);
    }

    /** As {@link #sampleScore} for {@link #CARDIOLOGY_READER}, whose score must be BM25 rather than a constant score. */
    static double bm25SampleScore(LocalCluster cluster, String index, String term, boolean dfs) {
        return assertBm25(sampleScore(cluster, CARDIOLOGY_READER, index, term, dfs));
    }

    /** Checks that {@code score} is a BM25 score rather than a constant score, and returns it. */
    private static double assertBm25(double score) {
        assertThat("expected BM25, not a constant score", score, not(closeTo(1.0, 0.0001)));
        return score;
    }

    static Map<String, Double> scoresById(TestRestClient.HttpResponse response) {
        Map<String, Double> scores = new HashMap<>();
        int hits = Math.min(hits(response), 30);
        for (int i = 0; i < hits; i++) {
            scores.put(
                response.getTextFromJsonBody("/hits/hits/" + i + "/_id"),
                response.getDoubleFromJsonBody("/hits/hits/" + i + "/_score")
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

    /**
     * Creates {@code index} with the documents that {@link #CARDIOLOGY_READER} may not read, which carry
     * {@link #HIDDEN_TERM}, with the readable documents, or with both.
     */
    static void createIndex(Client client, String index, int shards, boolean hidden, boolean readable) {
        create(client, index, shards);
        BulkRequestBuilder bulk = client.prepareBulk().setRefreshPolicy(IMMEDIATE);
        for (int i = 0; hidden && i < HIDDEN_DOCUMENTS; i++) {
            bulk.add(
                client.prepareIndex(index).setSource("dept", "oncology", "region", "z", "content", "filler " + HIDDEN_TERM + " n" + i)
            );
        }
        if (readable) {
            addReadable(bulk, client, index);
        }
        assertThat(bulk.get().hasFailures(), equalTo(false));
    }

    /** The readable documents: 20 notes and one sample that holds both {@link #HIDDEN_TERM} and {@link #SAMPLE_ONLY_TERM}. */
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
