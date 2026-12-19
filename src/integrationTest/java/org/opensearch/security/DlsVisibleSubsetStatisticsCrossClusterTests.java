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

import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.action.bulk.BulkRequestBuilder;
import org.opensearch.common.settings.Settings;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.certificate.TestCertificates;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.HIDDEN_TERM;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_DFS;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_DFS_PHYSICAL;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_PHYSICAL;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.SAMPLE_ONLY_TERM;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.createCorpus;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.createReadableCorpus;
import static org.opensearch.security.support.ConfigConstants.SECURITY_DLS_VISIBLE_SUBSET_STATISTICS;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;

/**
 * DLS with {@code plugins.security.dls.visible_subset_statistics} on the shards of a remote cluster.
 * <p>
 * Without {@code ccs_minimize_roundtrips}, the coordinating cluster sends the shard requests itself and does not declare
 * the DLS restriction, so each remote shard scopes its statistics on its own.
 */
public class DlsVisibleSubsetStatisticsCrossClusterTests {

    private static final String REMOTE = "dlsStatsRemote";
    private static final String NESTED = "dls_stats_nested";
    private static final String NESTED_PHYSICAL = "dls_stats_nested_physical";
    private static final String ONE_SHARD = "on_one_shard";

    private static final TestSecurityConfig.User ADMIN = new TestSecurityConfig.User("admin").roles(ALL_ACCESS);

    private static final TestSecurityConfig.Role READ_CARDIOLOGY = new TestSecurityConfig.Role("read_cardiology").clusterPermissions(
        "cluster_composite_ops_ro"
    ).indexPermissions("read", "indices:admin/shards/search_shards").dls("{\"term\":{\"dept\":\"cardiology\"}}").on("dls_stats*");

    private static final TestSecurityConfig.User CARDIOLOGY_READER = new TestSecurityConfig.User("cardiology_reader").roles(
        READ_CARDIOLOGY
    );

    /** Holds a rule that matches nothing and that has a Lucene form only after a rewrite, next to the cardiology rule. */
    private static final TestSecurityConfig.User EMPTY_TERMS_READER = new TestSecurityConfig.User("empty_terms_reader").roles(
        READ_CARDIOLOGY,
        new TestSecurityConfig.Role("read_no_dept").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read", "indices:admin/shards/search_shards")
            .dls("{\"terms\":{\"dept\":[]}}")
            .on("dls_stats*")
    );

    private static final TestCertificates CERTIFICATES = new TestCertificates();

    @ClassRule
    public static final LocalCluster remoteCluster = new LocalCluster.Builder().certificates(CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .clusterName(REMOTE)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN, CARDIOLOGY_READER, EMPTY_TERMS_READER)
        .build();

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().certificates(CERTIFICATES)
        .clusterManager(ClusterManager.SINGLE_REMOTE_CLIENT)
        .anonymousAuth(false)
        .clusterName("dlsStatsLocal")
        .remote(REMOTE, remoteCluster)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN, CARDIOLOGY_READER, EMPTY_TERMS_READER)
        .build();

    @BeforeClass
    public static void createTestData() {
        try (Client client = remoteCluster.getInternalNodeClient()) {
            createCorpus(client, INDEX, 1);
            createCorpus(client, INDEX_DFS, 3);
            createReadableCorpus(client, INDEX_PHYSICAL, 1);
            createReadableCorpus(client, INDEX_DFS_PHYSICAL, 3);
            createNestedCorpus(client, NESTED, true);
            createNestedCorpus(client, NESTED_PHYSICAL, false);
        }
    }

    @Before
    public void enableSetting() {
        setVisibleSubsetStatistics(true);
    }

    @After
    public void resetSetting() {
        setVisibleSubsetStatistics(false);
    }

    @Test
    public void remoteShardDeclaresTheRestrictionItself() {
        for (String term : new String[] { HIDDEN_TERM, SAMPLE_ONLY_TERM }) {
            double score = remoteSampleScore(CARDIOLOGY_READER, INDEX, term, false, false);
            assertThat("expected BM25, not a constant-score fallback", score, not(closeTo(1.0, 0.0001)));
            assertThat(term, score, closeTo(physicalScore(INDEX_PHYSICAL, term, false), 0.0001));
        }
        setVisibleSubsetStatistics(false);
        assertThat(
            "control: without the setting, statistics cover the whole shard",
            remoteSampleScore(CARDIOLOGY_READER, INDEX, HIDDEN_TERM, false, false),
            not(closeTo(physicalScore(INDEX_PHYSICAL, HIDDEN_TERM, false), 0.0001))
        );
    }

    @Test
    public void remoteClusterScopesStatisticsWhenItCoordinates() {
        // Core does not minimize roundtrips under dfs, so the remote cluster coordinates only this search.
        for (String term : new String[] { HIDDEN_TERM, SAMPLE_ONLY_TERM }) {
            assertThat(
                term,
                remoteSampleScore(CARDIOLOGY_READER, INDEX, term, false, true),
                closeTo(physicalScore(INDEX_PHYSICAL, term, false), 0.0001)
            );
        }
    }

    @Test
    public void remoteShardDeclaresARuleThatHasALuceneFormOnlyAfterARewrite() {
        assertThat(
            remoteSampleScore(EMPTY_TERMS_READER, INDEX, HIDDEN_TERM, false, false),
            closeTo(physicalScore(INDEX_PHYSICAL, HIDDEN_TERM, false), 0.0001)
        );
    }

    @Test
    public void remoteShardScoresWithoutStatisticsUnderDfs() {
        assertThat(remoteSampleScore(CARDIOLOGY_READER, INDEX_DFS, HIDDEN_TERM, true, false), closeTo(1.0, 0.0001));
    }

    @Test
    public void remoteShardScoresARescoreQueryWithoutStatisticsUnderDfs() {
        String rescore = "{\"query\":{\"match\":{\"content\":\""
            + SAMPLE_ONLY_TERM
            + "\"}},\"rescore\":{\"window_size\":10,\"query\":{\"rescore_query\":{\"match\":{\"content\":\""
            + HIDDEN_TERM
            + "\"}},\"query_weight\":0,\"rescore_query_weight\":1}}}";
        assertThat(topScore(remoteSearch(CARDIOLOGY_READER, INDEX_DFS, true, false, rescore), "/hits/hits/0/_score"), closeTo(1.0, 0.0001));
    }

    @Test
    public void remoteShardScopesTheStatisticsOfInnerHits() {
        double expected = topScore(
            search(remoteCluster, ADMIN, NESTED_PHYSICAL + "/_search", nestedQuery()),
            "/hits/hits/0/inner_hits/notes/hits/hits/0/_score"
        );
        double score = topScore(
            remoteSearch(CARDIOLOGY_READER, NESTED, false, false, nestedQuery()),
            "/hits/hits/0/inner_hits/notes/hits/hits/0/_score"
        );
        assertThat("expected BM25, not a constant-score fallback", score, not(closeTo(1.0, 0.0001)));
        assertThat(score, closeTo(expected, 0.0001));
    }

    @Test
    public void remoteShardScoresInnerHitsWithoutStatisticsUnderDfs() {
        assertThat(
            topScore(
                remoteSearch(CARDIOLOGY_READER, NESTED, true, false, nestedQuery()),
                "/hits/hits/0/inner_hits/notes/hits/hits/0/_score"
            ),
            closeTo(1.0, 0.0001)
        );
    }

    private static String nestedQuery() {
        return "{\"query\":{\"nested\":{\"path\":\"notes\",\"query\":{\"match\":{\"notes.text\":\""
            + HIDDEN_TERM
            + "\"}},\"inner_hits\":{}}}}";
    }

    /** Score of the single readable sample that holds {@code term}, searching the remote cluster from the local one. */
    private static double remoteSampleScore(
        TestSecurityConfig.User user,
        String index,
        String term,
        boolean dfs,
        boolean minimizeRoundtrips
    ) {
        return topScore(
            remoteSearch(user, index, dfs, minimizeRoundtrips, "{\"query\":{\"match\":{\"content\":\"" + term + "\"}}}"),
            "/hits/hits/0/_score"
        );
    }

    private static TestRestClient.HttpResponse remoteSearch(
        TestSecurityConfig.User user,
        String index,
        boolean dfs,
        boolean minimizeRoundtrips,
        String body
    ) {
        return search(
            cluster,
            user,
            REMOTE
                + ":"
                + index
                + "/_search?ccs_minimize_roundtrips="
                + minimizeRoundtrips
                + (dfs ? "&search_type=dfs_query_then_fetch" : ""),
            body
        );
    }

    /** Score of the sample holding {@code term} in an index that holds only readable documents, searching as admin. */
    private static double physicalScore(String index, String term, boolean dfs) {
        return topScore(
            search(
                remoteCluster,
                ADMIN,
                index + "/_search" + (dfs ? "?search_type=dfs_query_then_fetch" : ""),
                "{\"query\":{\"match\":{\"content\":\"" + term + "\"}}}"
            ),
            "/hits/hits/0/_score"
        );
    }

    private static TestRestClient.HttpResponse search(LocalCluster target, TestSecurityConfig.User user, String path, String body) {
        try (TestRestClient client = target.getRestClient(user)) {
            TestRestClient.HttpResponse response = client.postJson(path, body);
            response.assertStatusCode(200);
            assertThat(response.getBody(), response.getTextFromJsonBody("/_shards/failed"), equalTo("0"));
            // Still restricted: only the readable sample holds the term.
            assertThat(response.getBody(), response.getTextFromJsonBody("/hits/total/value"), equalTo("1"));
            return response;
        }
    }

    private static double topScore(TestRestClient.HttpResponse response, String pointer) {
        return Double.parseDouble(response.getTextFromJsonBody(pointer));
    }

    private static void setVisibleSubsetStatistics(boolean enabled) {
        for (LocalCluster target : List.of(remoteCluster, cluster)) {
            try (TestRestClient client = target.getRestClient(ADMIN)) {
                client.putJson("_cluster/settings", "{\"persistent\":{\"" + SECURITY_DLS_VISIBLE_SUBSET_STATISTICS + "\":" + enabled + "}}")
                    .assertStatusCode(200);
            }
        }
    }

    /**
     * Two shards, with every document routed to one of them so a search reads one shard's statistics and fetches its
     * inner hits in a separate request. With {@code hidden}, oncology parents whose notes hold {@link #HIDDEN_TERM} come
     * first; the readable cardiology parents follow in both indices.
     */
    private static void createNestedCorpus(Client client, String index, boolean hidden) {
        client.admin()
            .indices()
            .prepareCreate(index)
            .setSettings(Settings.builder().put("index.number_of_shards", 2).put("index.number_of_replicas", 0))
            .setMapping(
                Map.of(
                    "properties",
                    Map.of(
                        "dept",
                        Map.of("type", "keyword"),
                        "notes",
                        Map.of("type", "nested", "properties", Map.of("text", Map.of("type", "text")))
                    )
                )
            )
            .get();
        BulkRequestBuilder bulk = client.prepareBulk().setRefreshPolicy(IMMEDIATE);
        if (hidden) {
            for (int i = 0; i < 200; i++) {
                bulk.add(
                    client.prepareIndex(index)
                        .setRouting(ONE_SHARD)
                        .setSource(nestedDocument("oncology", "filler " + HIDDEN_TERM + " n" + i))
                );
            }
        }
        for (int i = 0; i < 20; i++) {
            bulk.add(client.prepareIndex(index).setRouting(ONE_SHARD).setSource(nestedDocument("cardiology", "cardio note " + i)));
        }
        bulk.add(
            client.prepareIndex(index)
                .setRouting(ONE_SHARD)
                .setSource(nestedDocument("cardiology", "sample " + HIDDEN_TERM + " " + SAMPLE_ONLY_TERM))
        );
        assertThat(bulk.get().hasFailures(), equalTo(false));
    }

    private static Map<String, Object> nestedDocument(String dept, String text) {
        return Map.of("dept", dept, "notes", List.of(Map.of("text", text)));
    }
}
