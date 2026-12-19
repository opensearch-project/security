/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.sample.resource.feature.enabled;

import com.carrotsearch.randomizedtesting.RandomizedRunner;
import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;
import org.junit.After;
import org.junit.Before;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.sample.resource.TestUtils;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.opensearch.sample.resource.TestUtils.LIMITED_ACCESS_USER;
import static org.opensearch.sample.resource.TestUtils.SAMPLE_READ_ONLY;
import static org.opensearch.sample.resource.TestUtils.newCluster;
import static org.opensearch.security.api.AbstractApiIntegrationTest.ok;
import static org.opensearch.security.support.ConfigConstants.SECURITY_DLS_VISIBLE_SUBSET_STATISTICS;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;

/**
 * Relevance scores of a resource search with {@code plugins.security.dls.visible_subset_statistics}.
 * <p>
 * Every sample resource has the same name. The subject can see one of five, so its score depends on whether the
 * statistics cover the five resources or only the shared one.
 */
@RunWith(RandomizedRunner.class)
@ThreadLeakScope(ThreadLeakScope.Scope.NONE)
public class ResourceSearchScoringTests {

    @ClassRule
    public static LocalCluster cluster = newCluster(true, true);

    private final TestUtils.ApiHelper api = new TestUtils.ApiHelper(cluster);

    @Before
    public void setup() throws Exception {
        String shared = null;
        for (int i = 0; i < 5; i++) {
            String id = api.createSampleResourceAs(USER_ADMIN);
            api.awaitSharingEntry(id);
            shared = shared == null ? id : shared;
        }
        String sharedId = shared;
        ok(() -> api.shareResource(sharedId, USER_ADMIN, LIMITED_ACCESS_USER, SAMPLE_READ_ONLY));
    }

    @After
    public void cleanup() {
        setVisibleSubsetStatistics(false);
        api.wipeOutResourceEntries();
    }

    @Test
    public void settingOnScoresSharedResourcesOverTheResourcesTheUserMaySee() throws Exception {
        setVisibleSubsetStatistics(false);
        double wholeIndex = sharedResourceScore();
        assertThat("control: without the setting, a search scores with BM25", wholeIndex, not(closeTo(1.0, 0.0001)));

        setVisibleSubsetStatistics(true);
        double scoped = sharedResourceScore();
        assertThat("expected BM25, not a constant-score fallback", scoped, not(closeTo(1.0, 0.0001)));
        assertThat("statistics cover only the shared resource", scoped, not(closeTo(wholeIndex, 0.0001)));
    }

    private double sharedResourceScore() throws Exception {
        TestRestClient.HttpResponse response = ok(
            () -> api.searchResources("{\"query\":{\"match\":{\"name\":\"sample\"}}}", LIMITED_ACCESS_USER)
        );
        assertThat(response.getTextFromJsonBody("/hits/total/value"), equalTo("1"));
        return Double.parseDouble(response.getTextFromJsonBody("/hits/hits/0/_score"));
    }

    private static void setVisibleSubsetStatistics(boolean enabled) {
        try (TestRestClient client = cluster.getRestClient(USER_ADMIN)) {
            client.putJson("_cluster/settings", "{\"persistent\":{\"" + SECURITY_DLS_VISIBLE_SUBSET_STATISTICS + "\":" + enabled + "}}")
                .assertStatusCode(200);
        }
    }
}
