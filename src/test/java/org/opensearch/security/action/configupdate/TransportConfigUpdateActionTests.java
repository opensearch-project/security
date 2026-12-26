/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.action.configupdate;

import java.util.concurrent.atomic.AtomicReference;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.Version;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Provider;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.security.auth.BackendRegistry;
import org.opensearch.security.configuration.ConfigurationRepository;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;

import org.mockito.ArgumentCaptor;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.arrayContaining;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.Assert.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class TransportConfigUpdateActionTests {

    private ConfigurationRepository configurationRepository;
    private BackendRegistry backendRegistry;
    private TransportConfigUpdateAction action;

    @Before
    public void setUp() {
        configurationRepository = mock(ConfigurationRepository.class);
        backendRegistry = mock(BackendRegistry.class);
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.localNode()).thenReturn(
            new DiscoveryNode("node", new TransportAddress(TransportAddress.META_ADDRESS, 9300), Version.CURRENT)
        );
        doAnswer(invocation -> {
            ActionListener<ConfigurationRepository.ConfigReloadResponse> listener = invocation.getArgument(2);
            listener.onResponse(null);
            return null;
        }).when(configurationRepository).reloadConfiguration(any(), any(), any());

        action = new TransportConfigUpdateAction(
            Settings.EMPTY,
            mock(ThreadPool.class),
            clusterService,
            mock(TransportService.class),
            configurationRepository,
            mock(ActionFilters.class),
            new Provider<BackendRegistry>() {
                @Override
                public BackendRegistry get() {
                    return backendRegistry;
                }
            }
        );
    }

    @Test
    public void internalUserWriteReloadsAndScopesCacheInvalidation() {
        ConfigUpdateRequest request = new ConfigUpdateRequest(new String[] { "internalusers" }, new String[] { "alice" });

        invoke(request);

        ArgumentCaptor<String[]> users = ArgumentCaptor.forClass(String[].class);
        verify(configurationRepository).reloadConfiguration(any(), users.capture(), any());
        assertThat(users.getValue(), arrayContaining("alice"));
        verify(backendRegistry, never()).invalidateUserCache(any());
        verify(backendRegistry, never()).invalidateCache();
    }

    @Test
    public void multiUserInternalUsersWriteReloadsAndScopesCacheInvalidation() {
        ConfigUpdateRequest request = new ConfigUpdateRequest(new String[] { "internalusers" }, new String[] { "alice", "bob" });

        invoke(request);

        ArgumentCaptor<String[]> users = ArgumentCaptor.forClass(String[].class);
        verify(configurationRepository).reloadConfiguration(any(), users.capture(), any());
        assertThat(users.getValue(), arrayContaining("alice", "bob"));
        verify(backendRegistry, never()).invalidateUserCache(any());
    }

    @Test
    public void rolesWriteReloadsWithFullCacheInvalidation() {
        ConfigUpdateRequest request = new ConfigUpdateRequest(new String[] { CType.ROLES.toLCString() });

        invoke(request);

        ArgumentCaptor<String[]> users = ArgumentCaptor.forClass(String[].class);
        verify(configurationRepository).reloadConfiguration(any(), users.capture(), any());
        assertThat(users.getValue(), nullValue());
        verify(backendRegistry, never()).invalidateUserCache(any());
    }

    @Test
    public void rolesMappingWriteReloadsWithFullCacheInvalidation() {
        ConfigUpdateRequest request = new ConfigUpdateRequest(new String[] { CType.ROLESMAPPING.toLCString() });

        invoke(request);

        ArgumentCaptor<String[]> users = ArgumentCaptor.forClass(String[].class);
        verify(configurationRepository).reloadConfiguration(any(), users.capture(), any());
        assertThat(users.getValue(), nullValue());
    }

    @Test
    public void internalUsersWriteWithoutEntityNamesReloadsWithFullCacheInvalidation() {
        ConfigUpdateRequest request = new ConfigUpdateRequest(new String[] { "internalusers" });

        invoke(request);

        ArgumentCaptor<String[]> users = ArgumentCaptor.forClass(String[].class);
        verify(configurationRepository).reloadConfiguration(any(), users.capture(), any());
        assertThat(users.getValue(), nullValue());
    }

    @Test
    public void cacheFlushInvalidatesNamedUsersWithoutReload() {
        ConfigUpdateRequest request = new ConfigUpdateRequest("internalusers", new String[] { "alice" });

        invoke(request);

        ArgumentCaptor<String[]> flushed = ArgumentCaptor.forClass(String[].class);
        verify(backendRegistry).invalidateUserCache(flushed.capture());
        assertThat(flushed.getValue(), arrayContaining("alice"));
        verify(configurationRepository, never()).reloadConfiguration(any(), any(), any());
        verify(configurationRepository, never()).reloadConfiguration(any(), any());
    }

    private void invoke(final ConfigUpdateRequest request) {
        AtomicReference<Exception> failure = new AtomicReference<>();
        action.nodeOperation(new TransportConfigUpdateAction.NodeConfigUpdateRequest(request), new ActionListener<>() {
            @Override
            public void onResponse(ConfigUpdateNodeResponse configUpdateNodeResponse) {}

            @Override
            public void onFailure(Exception e) {
                failure.set(e);
            }
        });
        assertNull(failure.get());
    }
}
