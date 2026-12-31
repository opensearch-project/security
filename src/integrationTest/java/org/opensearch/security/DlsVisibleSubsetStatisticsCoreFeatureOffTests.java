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

import org.junit.After;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;

import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.log.LogsRule;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.CARDIOLOGY_READER;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.HIDDEN_TERM;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.INDEX_DFS;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.LOOKUP_READER;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.sampleScore;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.setVisibleSubsetStatistics;

/**
 * The visible subset statistics setting on a node without the core feature: filter-level DLS scores as with the setting
 * off, and a warning says why.
 */
public class DlsVisibleSubsetStatisticsCoreFeatureOffTests {

    @ClassRule
    public static final LocalCluster cluster = DlsVisibleSubsetStatisticsTests.cluster("filter_level", false);

    @Rule
    public LogsRule logsRule = new LogsRule("org.opensearch.security.configuration.DlsFlsValveImpl");

    @BeforeClass
    public static void createTestData() {
        DlsVisibleSubsetStatisticsTests.createTestData(cluster);
    }

    @After
    public void resetSetting() {
        setVisibleSubsetStatistics(cluster, false);
    }

    @Test
    public void settingOnScoresAsTheSettingOff() {
        List<Double> off = scores();
        setVisibleSubsetStatistics(cluster, true);
        assertThat(scores(), equalTo(off));
        logsRule.assertThatContain("plugins.security.dls.visible_subset_statistics has no effect because the core feature");
    }

    private static List<Double> scores() {
        return List.of(
            sampleScore(cluster, CARDIOLOGY_READER, INDEX, HIDDEN_TERM, false),
            sampleScore(cluster, CARDIOLOGY_READER, INDEX_DFS, HIDDEN_TERM, true),
            sampleScore(cluster, LOOKUP_READER, INDEX, HIDDEN_TERM, false)
        );
    }
}
