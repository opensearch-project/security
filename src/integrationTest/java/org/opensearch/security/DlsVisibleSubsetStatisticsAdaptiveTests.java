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

import java.util.Map;

import org.junit.After;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.test.framework.cluster.LocalCluster;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.CARDIOLOGY_READER;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.HIDDEN_TERM;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_DFS;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_DFS_PHYSICAL;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_PHYSICAL;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_ROLES;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.LOOKUP_READER;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.SAMPLE_ONLY_TERM;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.TWO_ROLE_READER;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.physicalScore;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.sampleScore;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.scoresById;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.search;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.setVisibleSubsetStatistics;

/**
 * The visible subset statistics setting in the {@code adaptive} DLS mode: it scopes the statistics of a search that the
 * mode routes to filter level, and leaves reader-level DLS unchanged.
 */
public class DlsVisibleSubsetStatisticsAdaptiveTests {

    @ClassRule
    public static final LocalCluster cluster = DlsVisibleSubsetStatisticsTests.cluster("adaptive", true);

    @BeforeClass
    public static void createTestData() {
        DlsVisibleSubsetStatisticsTests.createTestData(cluster);
    }

    @After
    public void resetSetting() {
        setVisibleSubsetStatistics(cluster, false);
    }

    @Test
    public void settingOnLeavesReaderLevelDlsUnchanged() {
        Map<String, Map<String, Double>> off = readerLevelScores();
        setVisibleSubsetStatistics(cluster, true);
        assertThat(readerLevelScores(), equalTo(off));
    }

    private static Map<String, Map<String, Double>> readerLevelScores() {
        return Map.of(
            "hidden term",
            Map.of("score", sampleScore(cluster, CARDIOLOGY_READER, INDEX, HIDDEN_TERM, false)),
            "hidden term with dfs",
            Map.of("score", sampleScore(cluster, CARDIOLOGY_READER, INDEX_DFS, HIDDEN_TERM, true)),
            "sample only term",
            Map.of("score", sampleScore(cluster, CARDIOLOGY_READER, INDEX, SAMPLE_ONLY_TERM, false)),
            "two roles",
            scoresById(search(cluster, TWO_ROLE_READER, INDEX_ROLES, "{\"query\":{\"match\":{\"content\":\"twin\"}}}"))
        );
    }

    @Test
    public void settingOnScopesStatisticsOfATermsLookupRoutedToFilterLevel() {
        assertThat(
            "control: without the setting, statistics cover the whole shard",
            sampleScore(cluster, LOOKUP_READER, INDEX, HIDDEN_TERM, false),
            not(closeTo(physicalScore(cluster, INDEX_PHYSICAL, HIDDEN_TERM, false), 0.0001))
        );
        setVisibleSubsetStatistics(cluster, true);
        for (String term : new String[] { HIDDEN_TERM, SAMPLE_ONLY_TERM }) {
            assertThat(
                term,
                sampleScore(cluster, LOOKUP_READER, INDEX, term, false),
                closeTo(physicalScore(cluster, INDEX_PHYSICAL, term, false), 0.0001)
            );
            assertThat(
                term + " with dfs over three shards",
                sampleScore(cluster, LOOKUP_READER, INDEX_DFS, term, true),
                closeTo(physicalScore(cluster, INDEX_DFS_PHYSICAL, term, true), 0.0001)
            );
        }
    }
}
