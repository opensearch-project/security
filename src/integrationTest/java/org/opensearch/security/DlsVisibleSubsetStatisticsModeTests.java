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

import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;

import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.log.LogCapturingAppender;
import org.opensearch.test.framework.log.LogsRule;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.DlsVisibleSubsetStatisticsTests.setVisibleSubsetStatistics;

/**
 * The visible subset statistics setting in a DLS mode where it has no effect or a partial effect: a message says so
 * once.
 */
public class DlsVisibleSubsetStatisticsModeTests {

    @ClassRule
    public static final LocalCluster luceneLevel = DlsVisibleSubsetStatisticsTests.cluster("lucene_level", true);

    @ClassRule
    public static final LocalCluster adaptive = DlsVisibleSubsetStatisticsTests.cluster("adaptive", true);

    @Rule
    public LogsRule logsRule = new LogsRule("org.opensearch.security.configuration.DlsFlsValveImpl");

    @Test
    public void settingOnInLuceneLevelModeLogsThatItHasNoEffect() {
        assertLoggedOnce(luceneLevel, "plugins.security.dls.visible_subset_statistics has no effect in lucene_level mode");
    }

    @Test
    public void settingOnInAdaptiveModeLogsThatItAppliesToFilterLevelSearches() {
        assertLoggedOnce(
            adaptive,
            "plugins.security.dls.visible_subset_statistics applies in adaptive mode only to searches with terms lookup DLS rules"
        );
    }

    /** Turns the setting on twice on {@code cluster} and checks that {@code message} is logged once. */
    private static void assertLoggedOnce(LocalCluster cluster, String message) {
        try {
            setVisibleSubsetStatistics(cluster, true);
            setVisibleSubsetStatistics(cluster, false);
            setVisibleSubsetStatistics(cluster, true);
        } finally {
            setVisibleSubsetStatistics(cluster, false);
        }
        long logged = LogCapturingAppender.getLogMessagesAsString().stream().filter(m -> m.startsWith(message)).count();
        assertThat(LogCapturingAppender.getLogMessagesAsString().toString(), logged, equalTo(1L));
    }
}
