/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchModule;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.IndexToRuleMap;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class ResourceSharingReadRestrictionsTest {

    static final NamedXContentRegistry XCONTENT_REGISTRY = new NamedXContentRegistry(
        new SearchModule(Settings.EMPTY, List.of()).getNamedXContents()
    );
    static final User USER = new User("alice").withSecurityRoles(List.of("role_a")).withRoles("backend_a");
    static final User PLUGIN_USER = new User("plugin:org.example.ExamplePlugin");

    ThreadContext threadContext;
    AdminDNs adminDNs;
    ResourcePluginInfo resourcePluginInfo;
    OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting;
    ResourceSharingReadRestrictions subject;

    @Before
    @SuppressWarnings("unchecked")
    public void setUp() {
        threadContext = new ThreadContext(Settings.EMPTY);
        adminDNs = mock(AdminDNs.class);
        resourcePluginInfo = mock(ResourcePluginInfo.class);
        when(resourcePluginInfo.getResourceIndicesForProtectedTypes()).thenReturn(Set.of("resources"));
        resourceSharingEnabledSetting = mock(OpensearchDynamicSetting.class);
        when(resourceSharingEnabledSetting.getDynamicSettingValue()).thenReturn(true);
        subject = new ResourceSharingReadRestrictions(
            threadContext,
            adminDNs,
            resourcePluginInfo,
            resourceSharingEnabledSetting,
            XCONTENT_REGISTRY
        );
    }

    @Test
    public void restrictsResourceIndicesOfPluginRequests() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, USER);

        IndexToRuleMap<DlsRestriction> restrictions = subject.getRestrictions(List.of("resources", "logs")).orElseThrow();

        assertThat(
            restrictions.getIndexMap().get("resources").query(),
            equalTo(
                QueryBuilders.boolQuery()
                    .should(QueryBuilders.termsQuery("all_shared_principals", "public", "user:alice", "role:role_a", "backend:backend_a"))
                    .minimumShouldMatch(1)
            )
        );
        assertThat(restrictions.getIndexMap().get("logs"), is(DlsRestriction.NONE));
        assertTrue(subject.hasAnyRestrictions());
    }

    @Test
    public void restrictsResourceIndicesOfInternalRequests() {
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, USER);

        assertTrue(subject.getRestrictions(List.of("resources")).orElseThrow().getIndexMap().get("resources").hasRestrictions());
        assertTrue(subject.hasAnyRestrictions());
    }

    @Test
    public void restrictsResourceIndicesToWorkspacesOfUser() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, USER);
        when(resourcePluginInfo.workspacesFieldForIndex("resources")).thenReturn("workspaces");
        when(resourcePluginInfo.resolveWorkspacesForUser(USER)).thenReturn(Set.of("workspace_a"));

        IndexToRuleMap<DlsRestriction> restrictions = subject.getRestrictions(List.of("resources")).orElseThrow();

        assertThat(
            restrictions.getIndexMap().get("resources").query(),
            equalTo(
                QueryBuilders.boolQuery()
                    .should(QueryBuilders.termsQuery("all_shared_principals", "public", "user:alice", "role:role_a", "backend:backend_a"))
                    .should(QueryBuilders.termsQuery("workspaces", "workspace_a"))
                    .minimumShouldMatch(1)
            )
        );
    }

    @Test
    public void notApplicableToRequestsOfUsers() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, USER);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, USER);

        assertThat(subject.getRestrictions(List.of("resources")), is(Optional.empty()));
        assertFalse(subject.hasAnyRestrictions());
    }

    @Test
    public void notApplicableToAdmins() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, USER);
        when(adminDNs.isAdmin(USER)).thenReturn(true);

        assertThat(subject.getRestrictions(List.of("resources")), is(Optional.empty()));
        assertFalse(subject.hasAnyRestrictions());
    }

    @Test
    public void notApplicableWithoutAuthenticatedUser() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);

        assertThat(subject.getRestrictions(List.of("resources")), is(Optional.empty()));
        assertFalse(subject.hasAnyRestrictions());
    }

    @Test
    public void notApplicableIfResourceSharingIsDisabled() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, USER);
        when(resourceSharingEnabledSetting.getDynamicSettingValue()).thenReturn(false);

        assertThat(subject.getRestrictions(List.of("resources")), is(Optional.empty()));
        assertFalse(subject.hasAnyRestrictions());
    }

    @Test
    public void noRestrictionsWithoutProtectedTypes() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, USER);
        when(resourcePluginInfo.getResourceIndicesForProtectedTypes()).thenReturn(Set.of());

        assertTrue(subject.getRestrictions(List.of("resources")).orElseThrow().isUnrestricted());
        assertFalse(subject.hasAnyRestrictions());
    }

    @Test
    public void areAllResourceIndices() {
        assertTrue(subject.areAllResourceIndices(List.of("resources")));
        assertFalse(subject.areAllResourceIndices(List.of("resources", "logs")));
    }
}
