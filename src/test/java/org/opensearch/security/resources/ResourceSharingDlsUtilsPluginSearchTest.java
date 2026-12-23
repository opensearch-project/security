/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.indices.SystemIndexDescriptor;
import org.opensearch.indices.SystemIndices;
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

    @Before
    public void registerSystemIndices() {
        new SystemIndices(
            Map.of(
                OWNER_PLUGIN,
                List.of(new SystemIndexDescriptor(OWN_INDEX + "*", "owner")),
                OTHER_PLUGIN,
                List.of(new SystemIndexDescriptor(OTHER_PLUGIN_INDEX, "other"))
            )
        );
    }

    @After
    public void resetSystemIndexRegistry() {
        new SystemIndices(Map.of());
    }

    @Test
    public void pluginThatAsksForAllDocumentsOfItsOwnIndicesSkipsRestriction() {
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, Boolean.TRUE, OWN_INDEX, OWN_INDEX + "-2"), is(true));
    }

    @Test
    public void pluginThatDoesNotAskForAllDocumentsKeepsRestriction() {
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, null, OWN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, Boolean.FALSE, OWN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, "true", OWN_INDEX), is(false));
    }

    @Test
    public void indexOfOtherPluginKeepsRestriction() {
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, Boolean.TRUE, OTHER_PLUGIN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, Boolean.TRUE, OWN_INDEX, OTHER_PLUGIN_INDEX), is(false));
    }

    @Test
    public void indexThatIsNotSystemIndexOfPluginKeepsRestriction() {
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, Boolean.TRUE, REGULAR_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, Boolean.TRUE, OWN_INDEX, REGULAR_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(ownerPlugin, Boolean.TRUE), is(false));
    }

    @Test
    public void otherPluginSubjectKeepsRestriction() {
        User otherPlugin = new User("plugin:" + OTHER_PLUGIN);

        assertThat(isPluginSearchOfOwnSystemIndices(otherPlugin, Boolean.TRUE, OWN_INDEX), is(false));
    }

    @Test
    public void userRequestKeepsRestriction() {
        assertThat(isPluginSearchOfOwnSystemIndices(new User("resource_user"), Boolean.TRUE, OWN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(new User(OWNER_PLUGIN), Boolean.TRUE, OWN_INDEX), is(false));
        assertThat(isPluginSearchOfOwnSystemIndices(null, Boolean.TRUE, OWN_INDEX), is(false));
    }

    private static boolean isPluginSearchOfOwnSystemIndices(User user, Object allDocuments, String... indices) {
        return ResourceSharingDlsUtils.isPluginSearchOfOwnSystemIndices(user, allDocuments, Set.of(indices));
    }
}
