/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.util.Collections;
import java.util.List;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.plugins.SearchPlugin;
import org.opensearch.search.SearchModule;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.IndexToRuleMap;
import org.opensearch.security.spi.resources.ResourceProvider;
import org.opensearch.security.spi.resources.ResourceSharingExtension;
import org.opensearch.security.spi.resources.client.ResourceSharingClient;
import org.opensearch.security.user.User;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests for resource-sharing DLS query generation, including workspace-clause opt-in.
 */
public class ResourceSharingDlsUtilsTests {

    private NamedXContentRegistry xContentRegistry;
    private ResourcePluginInfo resourcePluginInfo;
    private User userWithWorkspaces;

    @Before
    public void setUp() {
        xContentRegistry = new NamedXContentRegistry(new SearchModule(Settings.EMPTY, List.<SearchPlugin>of()).getNamedXContents());
        resourcePluginInfo = new ResourcePluginInfo();
        userWithWorkspaces = new User("alice").withSecurityRoles(Set.of("analyst")).withRoles(Set.of());
    }

    @Test
    public void defaultProviderOmitsWorkspaceClauseEvenWhenUserHasWorkspaces() {
        register(defaultProvider("monitor", ".alerting-config"), workspaceResolver(Set.of("ws-analyst")));

        String query = renderedQuery(".alerting-config");

        assertTrue(query.contains("all_shared_principals"));
        assertFalse(query.contains("\"workspaces\""));
        assertFalse(query.contains("ws-analyst"));
    }

    @Test
    public void blankWorkspacesFieldOmitsWorkspaceClause() {
        register(providerWithField("dashboard", ".kibana", "  "), workspaceResolver(Set.of("ws-analyst")));

        String query = renderedQuery(".kibana");

        assertTrue(query.contains("all_shared_principals"));
        assertFalse(query.contains("ws-analyst"));
        assertFalse(ResourceSharingDlsUtils.hasWorkspacesClause("  ", Set.of("ws-analyst")));
        assertFalse(ResourceSharingDlsUtils.hasWorkspacesClause("", Set.of("ws-analyst")));
        assertFalse(ResourceSharingDlsUtils.hasWorkspacesClause(null, Set.of("ws-analyst")));
    }

    @Test
    public void explicitWorkspacesFieldIncludesTermsClause() {
        register(providerWithField("sample-resource", ".sample_resource", "workspaces"), workspaceResolver(Set.of("ws-analyst")));

        String query = renderedQuery(".sample_resource");

        assertTrue(query.contains("all_shared_principals"));
        assertTrue(query.contains("\"workspaces\""));
        assertTrue(query.contains("ws-analyst"));
        assertTrue(ResourceSharingDlsUtils.hasWorkspacesClause("workspaces", Set.of("ws-analyst")));
    }

    @Test
    public void customWorkspacesFieldNameIsUsedInTermsClause() {
        register(providerWithField("dashboard", ".kibana", "ws"), workspaceResolver(Set.of("ws-analyst")));

        String query = renderedQuery(".kibana");

        assertTrue(query.contains("\"ws\""));
        assertTrue(query.contains("ws-analyst"));
        assertFalse(query.contains("\"workspaces\""));
    }

    @Test
    public void emptyUserWorkspaceSetOmitsWorkspaceClauseEvenWhenFieldIsDeclared() {
        register(providerWithField("sample-resource", ".sample_resource", "workspaces"), workspaceResolver(Set.of()));

        String query = renderedQuery(".sample_resource");

        assertTrue(query.contains("all_shared_principals"));
        assertFalse(query.contains("\"workspaces\""));
        assertFalse(ResourceSharingDlsUtils.hasWorkspacesClause("workspaces", Set.of()));
        assertFalse(ResourceSharingDlsUtils.hasWorkspacesClause("workspaces", null));
    }

    @Test
    public void mixedProvidersApplyWorkspaceClauseOnlyOnDeclaredIndex() {
        ResourceSharingExtension optedIn = extensionWith(
            providerWithField("sample-resource", ".sample_resource", "workspaces"),
            workspaceResolver(Set.of("ws-analyst"))
        );
        ResourceSharingExtension optedOut = extensionWith(defaultProvider("monitor", ".alerting-config"), workspaceResolver(Set.of()));
        resourcePluginInfo.setResourceSharingExtensions(Set.of(optedIn, optedOut));

        IndexToRuleMap<DlsRestriction> restrictions = ResourceSharingDlsUtils.resourceRestrictions(
            xContentRegistry,
            List.of(".sample_resource", ".alerting-config"),
            userWithWorkspaces,
            resourcePluginInfo
        );

        String optedInQuery = rendered(restrictions, ".sample_resource");
        String optedOutQuery = rendered(restrictions, ".alerting-config");

        assertTrue(optedInQuery.contains("\"workspaces\""));
        assertTrue(optedInQuery.contains("ws-analyst"));
        assertFalse(optedOutQuery.contains("\"workspaces\""));
        assertFalse(optedOutQuery.contains("ws-analyst"));
        assertTrue(optedOutQuery.contains("all_shared_principals"));
    }

    @Test
    public void nullResourcePluginInfoOmitsWorkspaceClause() {
        IndexToRuleMap<DlsRestriction> restrictions = ResourceSharingDlsUtils.resourceRestrictions(
            xContentRegistry,
            List.of(".alerting-config"),
            userWithWorkspaces,
            null
        );

        String query = rendered(restrictions, ".alerting-config");
        assertTrue(query.contains("all_shared_principals"));
        assertFalse(query.contains("\"workspaces\""));
    }

    private String renderedQuery(String index) {
        IndexToRuleMap<DlsRestriction> restrictions = ResourceSharingDlsUtils.resourceRestrictions(
            xContentRegistry,
            List.of(index),
            userWithWorkspaces,
            resourcePluginInfo
        );
        return rendered(restrictions, index);
    }

    private static String rendered(IndexToRuleMap<DlsRestriction> restrictions, String index) {
        DlsRestriction restriction = restrictions.getIndexMap().get(index);
        return restriction.getQueries().get(0).getRenderedSource();
    }

    private void register(ResourceProvider provider, ResourceSharingExtension resolver) {
        resourcePluginInfo.setResourceSharingExtensions(Set.of(extensionWith(provider, resolver)));
    }

    private static ResourceSharingExtension extensionWith(ResourceProvider provider, ResourceSharingExtension resolver) {
        return new ResourceSharingExtension() {
            @Override
            public Set<ResourceProvider> getResourceProviders() {
                return Set.of(provider);
            }

            @Override
            public void assignResourceSharingClient(ResourceSharingClient client) {}

            @Override
            public Set<String> resolveWorkspacesForUser(String username, Set<String> securityRoles, Set<String> backendRoles) {
                return resolver.resolveWorkspacesForUser(username, securityRoles, backendRoles);
            }
        };
    }

    private static ResourceSharingExtension workspaceResolver(Set<String> workspaces) {
        return new ResourceSharingExtension() {
            @Override
            public Set<ResourceProvider> getResourceProviders() {
                return Collections.emptySet();
            }

            @Override
            public void assignResourceSharingClient(ResourceSharingClient client) {}

            @Override
            public Set<String> resolveWorkspacesForUser(String username, Set<String> securityRoles, Set<String> backendRoles) {
                return workspaces;
            }
        };
    }

    private static ResourceProvider defaultProvider(String type, String index) {
        return new ResourceProvider() {
            @Override
            public String resourceType() {
                return type;
            }

            @Override
            public String resourceIndexName() {
                return index;
            }
        };
    }

    private static ResourceProvider providerWithField(String type, String index, String field) {
        return new ResourceProvider() {
            @Override
            public String resourceType() {
                return type;
            }

            @Override
            public String resourceIndexName() {
                return index;
            }

            @Override
            public String workspacesField() {
                return field;
            }
        };
    }
}
