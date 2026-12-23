/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.sample.resource.feature.enabled;

import java.util.List;

import com.carrotsearch.randomizedtesting.RandomizedRunner;
import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;
import org.apache.hc.core5.http.message.BasicHeader;
import org.apache.http.HttpStatus;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.action.search.SearchAction;
import org.opensearch.sample.resource.TestUtils;
import org.opensearch.security.spi.resources.PluginSystemIndexSearch;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.sample.resource.TestUtils.FULL_ACCESS_USER;
import static org.opensearch.sample.resource.TestUtils.newClusterBuilder;
import static org.opensearch.sample.secure.actions.transport.SecurePluginTransportAction.SEARCH_ALL_DOCUMENTS;
import static org.opensearch.sample.utils.Constants.RESOURCE_GROUP_TYPE;
import static org.opensearch.sample.utils.Constants.RESOURCE_INDEX_NAME;
import static org.opensearch.sample.utils.Constants.RESOURCE_TYPE;
import static org.opensearch.sample.utils.Constants.SAMPLE_RESOURCE_PLUGIN_PREFIX;
import static org.opensearch.sample.utils.Constants.WORKSPACE_TYPE;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;

/**
 * A plugin subject that asks for all documents of its own system index finds the resources that the authenticated user
 * cannot see. Every other search of the index stays limited to the resources that the user can see.
 * <p>
 * Each subclass starts one cluster with one privileges evaluation type.
 */
@RunWith(RandomizedRunner.class)
@ThreadLeakScope(ThreadLeakScope.Scope.NONE)
public abstract class PluginSearchAllDocumentsTests {

    private final LocalCluster cluster;
    private final TestUtils.ApiHelper api;

    /**
     * Creates the tests for a cluster.
     *
     * @param cluster the cluster under test
     */
    protected PluginSearchAllDocumentsTests(LocalCluster cluster) {
        this.cluster = cluster;
        this.api = new TestUtils.ApiHelper(cluster);
    }

    /**
     * Returns a cluster with resource sharing and system index protection enabled.
     *
     * @param privilegesEvaluationType {@code legacy} or {@code v4}
     * @return the cluster
     */
    protected static LocalCluster newCluster(String privilegesEvaluationType) {
        return newClusterBuilder(true, true, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE)).privilegesEvaluationType(
            privilegesEvaluationType
        ).build();
    }

    /**
     * Writes one resource that only {@link TestSecurityConfig.User#USER_ADMIN} can see, directly into the resource
     * index, because the v4 evaluator does not authorize the sample plugin's create action.
     */
    @Before
    public void createResourceOfOtherUser() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            HttpResponse response = client.putJson(RESOURCE_INDEX_NAME + "/_doc/resource-of-other-user?refresh=true", """
                {"name": "sample", "resource_type": "%s", "all_shared_principals": ["user:%s"]}
                """.formatted(RESOURCE_TYPE, USER_ADMIN.getName()));
            assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_CREATED));
        }
    }

    @After
    public void cleanup() {
        api.wipeOutResourceEntries();
    }

    @Test
    public void pluginSearchOfAllDocumentsFindsResourceThatUserCannotSee() {
        HttpResponse response = runAction(SEARCH_ALL_DOCUMENTS);

        assertHits(response, 1);
    }

    @Test
    public void pluginSearchWithoutAllDocumentsFindsOnlyResourcesThatUserCanSee() {
        HttpResponse response = runAction(SearchAction.NAME);

        assertHits(response, 0);
    }

    @Test
    public void requestHeaderDoesNotAskForAllDocuments() {
        HttpResponse response = runAction(SearchAction.NAME, new BasicHeader(PluginSystemIndexSearch.ALL_DOCUMENTS, "true"));

        assertHits(response, 0);
    }

    private static void assertHits(HttpResponse response, int hits) {
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getTextFromJsonBody("/message"), equalTo("number_of_hits: " + hits));
    }

    private HttpResponse runAction(String action, BasicHeader... headers) {
        try (TestRestClient client = cluster.getRestClient(FULL_ACCESS_USER)) {
            return client.postJson(SAMPLE_RESOURCE_PLUGIN_PREFIX + "/run_action", """
                {"action": "%s", "index": "%s"}
                """.formatted(action, RESOURCE_INDEX_NAME), headers);
        }
    }
}
