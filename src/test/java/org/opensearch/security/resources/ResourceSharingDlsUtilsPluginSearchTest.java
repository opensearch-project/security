/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.util.Map;
import java.util.Set;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.OriginalIndices;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.spi.resources.PluginSystemIndexSearch;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SystemIndexTestUtils;
import org.opensearch.security.user.User;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * Tests when a plugin subject's search of its own system indices skips the resource sharing restriction.
 */
public class ResourceSharingDlsUtilsPluginSearchTest {

    private static final String OWNER_PLUGIN = "org.opensearch.security.test.OwnerPlugin";
    private static final String OTHER_PLUGIN = "org.opensearch.security.test.OtherPlugin";
    private static final String OWN_INDEX = ".owner-resources";
    private static final String OTHER_PLUGIN_INDEX = ".other-resources";
    private static final String REGULAR_INDEX = "regular-index";

    private final User ownerPlugin = new User("plugin:" + OWNER_PLUGIN);
    private ThreadContext threadContext;

    @Before
    public void setUp() {
        SystemIndexTestUtils.registerPluginIndexPatterns(
            Map.of(OWNER_PLUGIN, new String[] { OWN_INDEX + "*" }, OTHER_PLUGIN, new String[] { OTHER_PLUGIN_INDEX })
        );
        threadContext = new ThreadContext(Settings.EMPTY);
    }

    @After
    public void tearDown() {
        SystemIndexTestUtils.reset();
    }

    @Test
    public void pluginThatAsksForAllDocumentsOfItsOwnIndicesSkipsRestriction() {
        askForAllDocuments(Boolean.TRUE);

        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OWN_INDEX, OWN_INDEX + "-2"), is(true));
    }

    @Test
    public void pluginThatDoesNotAskForAllDocumentsKeepsRestriction() {
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OWN_INDEX), is(false));
        askForAllDocuments(Boolean.FALSE);
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OWN_INDEX), is(false));
    }

    @Test
    public void transientThatIsNotBooleanTrueKeepsRestriction() {
        askForAllDocuments("true");

        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OWN_INDEX), is(false));
    }

    @Test
    public void headerWithTransientNameKeepsRestriction() {
        threadContext.putHeader(PluginSystemIndexSearch.ALL_DOCUMENTS, "true");

        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OWN_INDEX), is(false));
    }

    @Test
    public void searchThatAlsoReadsRemoteClusterKeepsRestriction() {
        askForAllDocuments(Boolean.TRUE);
        ResolvedIndices withRemote = ResolvedIndices.of(OWN_INDEX)
            .withRemoteIndices(Map.of("remote", new OriginalIndices(new String[] { "any-index" }, IndicesOptions.LENIENT_EXPAND_OPEN)));

        assertThat(
            ResourceSharingDlsUtils.isPluginSearchOfOwnSystemIndices(ownerPlugin, threadContext, withRemote, Set.of(OWN_INDEX)),
            is(false)
        );
    }

    @Test
    public void indexOfOtherPluginKeepsRestriction() {
        askForAllDocuments(Boolean.TRUE);

        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OTHER_PLUGIN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OWN_INDEX, OTHER_PLUGIN_INDEX), is(false));
    }

    @Test
    public void indexThatIsNotSystemIndexOfPluginKeepsRestriction() {
        askForAllDocuments(Boolean.TRUE);

        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, REGULAR_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, OWN_INDEX, REGULAR_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin), is(false));
    }

    @Test
    public void otherPluginSubjectKeepsRestriction() {
        askForAllDocuments(Boolean.TRUE);

        assertThat(isPluginSearchOfOwnSystemIndices(new User("plugin:" + OTHER_PLUGIN), OWN_INDEX), is(false));
    }

    @Test
    public void userRequestKeepsRestriction() {
        askForAllDocuments(Boolean.TRUE);

        assertThat(isPluginSearchOfOwnSystemIndices(new User("resource_user"), OWN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(new User(OWNER_PLUGIN), OWN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(null, OWN_INDEX), is(false));
    }

    @Test
    public void userOfRequestDecidesAndNotAuthenticatedUser() {
        askForAllDocuments(Boolean.TRUE);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, ownerPlugin);

        assertThat(isPluginSearchOfOwnSystemIndices(new User("resource_user"), OWN_INDEX), is(false));
    }

    private void askForAllDocuments(Object value) {
        threadContext.putTransient(PluginSystemIndexSearch.ALL_DOCUMENTS, value);
    }

    private boolean isPluginSearchOfOwnSystemIndices(User user, String... indices) {
        return ResourceSharingDlsUtils.isPluginSearchOfOwnSystemIndices(user, threadContext, ResolvedIndices.of(indices), Set.of(indices));
    }
}
