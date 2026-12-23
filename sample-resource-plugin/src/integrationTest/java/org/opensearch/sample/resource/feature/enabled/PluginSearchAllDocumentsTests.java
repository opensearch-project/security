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
import org.apache.http.HttpStatus;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.action.search.SearchAction;
import org.opensearch.sample.resource.TestUtils;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.sample.resource.TestUtils.FULL_ACCESS_USER;
import static org.opensearch.sample.resource.TestUtils.RESOURCE_SHARING_INDEX;
import static org.opensearch.sample.resource.TestUtils.newClusterBuilder;
import static org.opensearch.sample.secure.actions.transport.SecurePluginTransportAction.SEARCH_ALL_DOCUMENTS;
import static org.opensearch.sample.secure.actions.transport.SecurePluginTransportAction.SEARCH_FROM_ALL_DOCUMENTS_LISTENER;
import static org.opensearch.sample.utils.Constants.RESOURCE_GROUP_TYPE;
import static org.opensearch.sample.utils.Constants.RESOURCE_INDEX_NAME;
import static org.opensearch.sample.utils.Constants.RESOURCE_TYPE;
import static org.opensearch.sample.utils.Constants.SAMPLE_RESOURCE_PLUGIN_PREFIX;
import static org.opensearch.sample.utils.Constants.WORKSPACE_TYPE;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;

/**
 * A plugin subject that asks for all documents of its own system index finds the resources that the authenticated user
 * cannot see. Every other search returns what it returns without the request.
 * <p>
 * Each subclass starts one cluster with one privileges evaluation type and one system index protection setting.
 */
@RunWith(RandomizedRunner.class)
@ThreadLeakScope(ThreadLeakScope.Scope.NONE)
public abstract class PluginSearchAllDocumentsTests {

    private static final String OWN_INDEX_ALIAS = "sample-resource-alias";
    private static final String OTHER_INDEX = "test-index-other";
    private static final String OWN_AND_OTHER_INDEX_ALIAS = "sample-resource-and-other-alias";

    private final LocalCluster cluster;
    private final String privilegesEvaluationType;
    private final TestUtils.ApiHelper api;

    /**
     * Creates the tests for a cluster.
     *
     * @param cluster the cluster under test
     * @param privilegesEvaluationType the type the cluster starts with, {@code legacy} or {@code v4}
     */
    protected PluginSearchAllDocumentsTests(LocalCluster cluster, String privilegesEvaluationType) {
        this.cluster = cluster;
        this.privilegesEvaluationType = privilegesEvaluationType;
        this.api = new TestUtils.ApiHelper(cluster);
    }

    /**
     * Returns a cluster with resource sharing enabled.
     *
     * @param privilegesEvaluationType {@code legacy} or {@code v4}
     * @param systemIndexEnabled whether system index protection is enabled
     * @return the cluster
     */
    protected static LocalCluster newCluster(String privilegesEvaluationType, boolean systemIndexEnabled) {
        return newClusterBuilder(true, systemIndexEnabled, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE))
            .privilegesEvaluationType(privilegesEvaluationType)
            .build();
    }

    /**
     * Writes one resource that only {@link TestSecurityConfig.User#USER_ADMIN} can see directly into the resource index,
     * because the v4 evaluator does not authorize the sample plugin's create action. Also writes one document into a
     * regular index and adds the aliases.
     */
    @Before
    public void createDocuments() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            HttpResponse resource = client.putJson(RESOURCE_INDEX_NAME + "/_doc/resource-of-other-user?refresh=true", """
                {"name": "sample", "resource_type": "%s", "all_shared_principals": ["user:%s"]}
                """.formatted(RESOURCE_TYPE, USER_ADMIN.getName()));
            assertThat(resource.getBody(), resource.getStatusCode(), equalTo(HttpStatus.SC_CREATED));
            HttpResponse other = client.putJson(OTHER_INDEX + "/_doc/1?refresh=true", "{\"field\": \"value\"}");
            assertThat(other.getBody(), other.getStatusCode() / 100, equalTo(2));
            HttpResponse aliases = client.postJson("_aliases", """
                {"actions": [
                  {"add": {"index": "%s", "alias": "%s"}},
                  {"add": {"indices": ["%s", "%s"], "alias": "%s"}}
                ]}
                """.formatted(RESOURCE_INDEX_NAME, OWN_INDEX_ALIAS, RESOURCE_INDEX_NAME, OTHER_INDEX, OWN_AND_OTHER_INDEX_ALIAS));
            assertThat(aliases.getBody(), aliases.getStatusCode(), equalTo(HttpStatus.SC_OK));
        }
    }

    @After
    public void cleanup() {
        api.wipeOutResourceEntries();
    }

    @Test
    public void pluginSearchOfAllDocumentsFindsResourceThatUserCannotSee() {
        assertHits(runAction(SEARCH_ALL_DOCUMENTS, RESOURCE_INDEX_NAME), 1);
    }

    @Test
    public void pluginSearchOfAllDocumentsThroughAliasOfOwnIndexFindsResourceThatUserCannotSee() {
        HttpResponse response = runAction(SEARCH_ALL_DOCUMENTS, OWN_INDEX_ALIAS);

        if ("v4".equals(privilegesEvaluationType)) {
            // The v4 evaluator grants a plugin its system indices by name, not through an alias
            assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_FORBIDDEN));
        } else {
            assertHits(response, 1);
        }
    }

    @Test
    public void pluginSearchWithoutAllDocumentsFindsOnlyResourcesThatUserCanSee() {
        assertHits(runAction(SearchAction.NAME, RESOURCE_INDEX_NAME), 0);
    }

    @Test
    public void searchFromListenerOfAllDocumentsSearchGetsWhatUserGets() {
        HttpResponse fromListener = runAction(SEARCH_FROM_ALL_DOCUMENTS_LISTENER, RESOURCE_INDEX_NAME);
        try (TestRestClient client = cluster.getRestClient(FULL_ACCESS_USER)) {
            HttpResponse user = client.get(RESOURCE_INDEX_NAME + "/_search");

            assertThat(fromListener.getBody(), fromListener.getStatusCode(), equalTo(user.getStatusCode()));
            if (user.getStatusCode() == HttpStatus.SC_OK) {
                assertThat(fromListener.getTextFromJsonBody("/message"), equalTo("number_of_hits: " + userHits(user)));
            }
        }
    }

    @Test
    public void allDocumentsHaveNoEffectThroughAliasOfOwnAndOtherIndex() {
        assertSameAsPluginSearch(OWN_AND_OTHER_INDEX_ALIAS);
    }

    @Test
    public void allDocumentsHaveNoEffectOnOwnAndOtherIndex() {
        assertSameAsPluginSearch(RESOURCE_INDEX_NAME + "," + OTHER_INDEX);
    }

    @Test
    public void allDocumentsHaveNoEffectOnIndexOfSecurityPlugin() {
        assertSameAsPluginSearch(RESOURCE_SHARING_INDEX);
    }

    private void assertSameAsPluginSearch(String index) {
        HttpResponse allDocuments = runAction(SEARCH_ALL_DOCUMENTS, index);
        HttpResponse plain = runAction(SearchAction.NAME, index);

        assertThat(allDocuments.getBody(), allDocuments.getStatusCode(), equalTo(plain.getStatusCode()));
        if (plain.getStatusCode() == HttpStatus.SC_OK) {
            assertThat(allDocuments.getTextFromJsonBody("/message"), equalTo(plain.getTextFromJsonBody("/message")));
        }
    }

    private static String userHits(HttpResponse response) {
        return response.getTextFromJsonBody("/hits/total/value");
    }

    private static void assertHits(HttpResponse response, int hits) {
        assertThat(response.getBody(), response.getStatusCode(), equalTo(HttpStatus.SC_OK));
        assertThat(response.getTextFromJsonBody("/message"), equalTo("number_of_hits: " + hits));
    }

    private HttpResponse runAction(String action, String index) {
        try (TestRestClient client = cluster.getRestClient(FULL_ACCESS_USER)) {
            return client.postJson(SAMPLE_RESOURCE_PLUGIN_PREFIX + "/run_action", """
                {"action": "%s", "index": "%s"}
                """.formatted(action, index));
        }
    }
}
