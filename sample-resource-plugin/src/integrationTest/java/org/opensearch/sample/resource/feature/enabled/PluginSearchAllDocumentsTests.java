/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.sample.resource.feature.enabled;

import java.util.List;
import java.util.Map;

import com.carrotsearch.randomizedtesting.RandomizedRunner;
import com.carrotsearch.randomizedtesting.annotations.Name;
import com.carrotsearch.randomizedtesting.annotations.ParametersFactory;
import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;
import org.apache.http.HttpStatus;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Suite;

import org.opensearch.action.search.SearchAction;
import org.opensearch.sample.resource.TestUtils;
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
import static org.opensearch.sample.utils.Constants.RESOURCE_INDEX_NAME;
import static org.opensearch.sample.utils.Constants.RESOURCE_TYPE;
import static org.opensearch.security.support.ConfigConstants.SECURITY_UNSUPPORTED_RESTAPI_ALLOW_SECURITYCONFIG_MODIFICATION;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;
import static org.opensearch.test.framework.matcher.RestMatchers.isCreated;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * A plugin subject that asks for all documents of its own system index finds the resources that the user cannot see.
 * <p>
 * One cluster runs per system index protection setting, and each test runs once per privileges evaluation type.
 */
@RunWith(Suite.class)
@Suite.SuiteClasses({ PluginSearchAllDocumentsTests.SystemIndexEnabled.class, PluginSearchAllDocumentsTests.SystemIndexDisabled.class })
public class PluginSearchAllDocumentsTests {

    private static final List<Object[]> EVALUATORS = List.of(new Object[] { "legacy" }, new Object[] { "v4" });
    private static final String OWN_INDEX_ALIAS = "sample-resource-alias";
    private static final String OTHER_INDEX = "test-index-other";
    private static final String OWN_AND_OTHER_INDEX_ALIAS = "sample-resource-and-other-alias";

    /**
     * Runs the tests with system index protection enabled.
     */
    @RunWith(RandomizedRunner.class)
    @ThreadLeakScope(ThreadLeakScope.Scope.NONE)
    public static class SystemIndexEnabled extends Tests {

        /**
         * The cluster under test.
         */
        @ClassRule
        public static final LocalCluster CLUSTER = newCluster(true);

        /**
         * Returns the privileges evaluation types to run each test with.
         *
         * @return the types
         */
        @ParametersFactory
        public static Iterable<Object[]> evaluators() {
            return EVALUATORS;
        }

        /**
         * Creates the documents once for the cluster.
         */
        @BeforeClass
        public static void createDocuments() {
            Tests.createDocuments(CLUSTER);
        }

        /**
         * Removes the resources once for the cluster.
         */
        @AfterClass
        public static void wipeDocuments() {
            new TestUtils.ApiHelper(CLUSTER).wipeOutResourceEntries();
        }

        /**
         * Creates the tests for one privileges evaluation type.
         *
         * @param evaluator {@code legacy} or {@code v4}
         */
        public SystemIndexEnabled(@Name("evaluator") String evaluator) {
            super(CLUSTER, evaluator);
        }
    }

    /**
     * Runs the tests with system index protection disabled.
     */
    @RunWith(RandomizedRunner.class)
    @ThreadLeakScope(ThreadLeakScope.Scope.NONE)
    public static class SystemIndexDisabled extends Tests {

        /**
         * The cluster under test.
         */
        @ClassRule
        public static final LocalCluster CLUSTER = newCluster(false);

        /**
         * Returns the privileges evaluation types to run each test with.
         *
         * @return the types
         */
        @ParametersFactory
        public static Iterable<Object[]> evaluators() {
            return EVALUATORS;
        }

        /**
         * Creates the documents once for the cluster.
         */
        @BeforeClass
        public static void createDocuments() {
            Tests.createDocuments(CLUSTER);
        }

        /**
         * Removes the resources once for the cluster.
         */
        @AfterClass
        public static void wipeDocuments() {
            new TestUtils.ApiHelper(CLUSTER).wipeOutResourceEntries();
        }

        /**
         * Creates the tests for one privileges evaluation type.
         *
         * @param evaluator {@code legacy} or {@code v4}
         */
        public SystemIndexDisabled(@Name("evaluator") String evaluator) {
            super(CLUSTER, evaluator);
        }
    }

    private static LocalCluster newCluster(boolean systemIndexEnabled) {
        return newClusterBuilder(true, systemIndexEnabled).nodeSettings(
            Map.of(SECURITY_UNSUPPORTED_RESTAPI_ALLOW_SECURITYCONFIG_MODIFICATION, true)
        ).build();
    }

    /**
     * The tests, run on a cluster that the subclass starts and switched to one privileges evaluation type.
     */
    public abstract static class Tests {

        private final LocalCluster cluster;
        private final String evaluator;
        private final TestUtils.ApiHelper api;

        /**
         * Creates the tests for a cluster and a privileges evaluation type.
         *
         * @param cluster the cluster under test
         * @param evaluator {@code legacy} or {@code v4}
         */
        protected Tests(LocalCluster cluster, String evaluator) {
            this.cluster = cluster;
            this.evaluator = evaluator;
            this.api = new TestUtils.ApiHelper(cluster);
        }

        /**
         * Writes a resource that only the admin user can see directly, because the v4 evaluator does not authorize the
         * sample plugin's create action, plus a document in a regular index and the aliases.
         */
        protected static void createDocuments(LocalCluster cluster) {
            try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
                assertThat(client.putJson(RESOURCE_INDEX_NAME + "/_doc/resource-of-other-user?refresh=true", """
                    {"name": "sample", "resource_type": "%s", "all_shared_principals": ["user:%s"]}
                    """.formatted(RESOURCE_TYPE, USER_ADMIN.getName())), isCreated());
                assertThat(client.putJson(OTHER_INDEX + "/_doc/1?refresh=true", "{\"field\": \"value\"}"), isCreated());
                assertThat(
                    client.postJson("_aliases", """
                        {"actions": [
                          {"add": {"index": "%s", "alias": "%s"}},
                          {"add": {"indices": ["%s", "%s"], "alias": "%s"}}
                        ]}
                        """.formatted(RESOURCE_INDEX_NAME, OWN_INDEX_ALIAS, RESOURCE_INDEX_NAME, OTHER_INDEX, OWN_AND_OTHER_INDEX_ALIAS)),
                    isOk()
                );
            }
        }

        @Before
        public void setPrivilegesEvaluationType() {
            try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
                assertThat(client.patch("_plugins/_security/api/securityconfig", """
                    [{"op": "add", "path": "/config/dynamic/privileges_evaluation_type", "value": "%s"}]
                    """.formatted(evaluator)), isOk());
            }
        }

        @Test
        public void pluginSearchOfAllDocumentsFindsResourceThatUserCannotSee() {
            assertHits(runAction(SEARCH_ALL_DOCUMENTS, RESOURCE_INDEX_NAME), 1);
        }

        @Test
        public void pluginSearchOfAllDocumentsThroughAliasOfOwnIndexFindsResourceThatUserCannotSee() {
            HttpResponse response = runAction(SEARCH_ALL_DOCUMENTS, OWN_INDEX_ALIAS);

            if ("v4".equals(evaluator)) {
                // The v4 evaluator grants a plugin its system indices by name, not through an alias
                assertThat(response, isForbidden());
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
            HttpResponse user = api.searchResourceIndex(FULL_ACCESS_USER);

            assertThat(fromListener.getBody(), fromListener.getStatusCode(), equalTo(user.getStatusCode()));
            if (user.getStatusCode() == HttpStatus.SC_OK) {
                assertThat(
                    fromListener.getTextFromJsonBody("/message"),
                    equalTo("number_of_hits: " + user.getTextFromJsonBody("/hits/total/value"))
                );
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

        private static void assertHits(HttpResponse response, int hits) {
            assertThat(response, isOk());
            assertThat(response.getTextFromJsonBody("/message"), equalTo("number_of_hits: " + hits));
        }

        private HttpResponse runAction(String action, String index) {
            return api.runPluginAction(FULL_ACCESS_USER, action, index);
        }
    }
}
