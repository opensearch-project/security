/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.OriginalIndices;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.indices.SystemIndexDescriptor;
import org.opensearch.indices.SystemIndices;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.dlsfls.DlsFlsBaseContext;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.spi.resources.PluginSystemIndexSearch;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests which plugin subject searches {@link DlsFlsValveImpl} lets skip the resource sharing restriction.
 */
public class DlsFlsValveImplPluginSearchTest {

    private static final String PLUGIN = "org.opensearch.security.test.OwnerPlugin";
    private static final String OWN_INDEX = ".owner-resources";

    private final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
    private final PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
    private DlsFlsValveImpl valve;

    @Before
    public void setUp() {
        new SystemIndices(Map.of(PLUGIN, List.of(new SystemIndexDescriptor(OWN_INDEX, "owner"))));
        when(context.getUser()).thenReturn(new User("plugin:" + PLUGIN));
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        @SuppressWarnings("unchecked")
        OpensearchDynamicSetting<Boolean> resourceSharingEnabled = mock(OpensearchDynamicSetting.class);
        valve = new DlsFlsValveImpl(
            Settings.EMPTY,
            mock(Client.class),
            mock(ClusterService.class),
            NamedXContentRegistry.EMPTY,
            threadPool,
            mock(DlsFlsBaseContext.class),
            mock(AdminDNs.class),
            mock(ResourcePluginInfo.class),
            resourceSharingEnabled
        );
    }

    @After
    public void resetSystemIndexRegistry() {
        new SystemIndices(Map.of());
    }

    @Test
    public void localSearchOfOwnIndexWithTransientSkipsRestriction() {
        threadContext.putTransient(PluginSystemIndexSearch.ALL_DOCUMENTS, Boolean.TRUE);

        assertThat(valve.isPluginSearchOfOwnSystemIndices(context, ResolvedIndices.of(OWN_INDEX), Set.of(OWN_INDEX)), is(true));
    }

    @Test
    public void searchThatAlsoReadsRemoteClusterKeepsRestriction() {
        threadContext.putTransient(PluginSystemIndexSearch.ALL_DOCUMENTS, Boolean.TRUE);
        ResolvedIndices withRemote = ResolvedIndices.of(OWN_INDEX)
            .withRemoteIndices(Map.of("remote", new OriginalIndices(new String[] { "any-index" }, IndicesOptions.LENIENT_EXPAND_OPEN)));

        assertThat(valve.isPluginSearchOfOwnSystemIndices(context, withRemote, Set.of(OWN_INDEX)), is(false));
    }

    @Test
    public void headerWithTransientNameKeepsRestriction() {
        threadContext.putHeader(PluginSystemIndexSearch.ALL_DOCUMENTS, "true");

        assertThat(valve.isPluginSearchOfOwnSystemIndices(context, ResolvedIndices.of(OWN_INDEX), Set.of(OWN_INDEX)), is(false));
    }

    @Test
    public void userOfRequestDecidesAndNotAuthenticatedUser() {
        threadContext.putTransient(PluginSystemIndexSearch.ALL_DOCUMENTS, Boolean.TRUE);
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, new User("plugin:" + PLUGIN));
        when(context.getUser()).thenReturn(new User("resource_user"));

        assertThat(valve.isPluginSearchOfOwnSystemIndices(context, ResolvedIndices.of(OWN_INDEX), Set.of(OWN_INDEX)), is(false));
    }
}
