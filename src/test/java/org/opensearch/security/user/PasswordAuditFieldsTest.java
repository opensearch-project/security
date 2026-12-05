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

package org.opensearch.security.user;

import java.util.List;
import java.util.Map;

import org.junit.Test;

import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.common.settings.Settings;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class PasswordAuditFieldsTest {

    private static final String SETTING = "node.attr." + PasswordAuditFields.INTERNAL_NODE_ATTRIBUTE;

    private static DiscoveryNode node(final Map<String, String> attributes) {
        final var node = mock(DiscoveryNode.class);
        when(node.getAttributes()).thenReturn(attributes);
        return node;
    }

    private static DiscoveryNodes nodes(final DiscoveryNode... nodes) {
        final var discoveryNodes = mock(DiscoveryNodes.class);
        when(discoveryNodes.iterator()).thenReturn(List.of(nodes).iterator());
        return discoveryNodes;
    }

    @Test
    public void supportedWhenEveryNodeAdvertisesTheAttribute() {
        final var upgraded = Map.of(PasswordAuditFields.INTERNAL_NODE_ATTRIBUTE, "true");
        assertThat(PasswordAuditFields.allNodesSupport(nodes(node(upgraded), node(upgraded))), is(true));
    }

    @Test
    public void notSupportedWhileOneNodeLacksTheAttribute() {
        final var upgraded = Map.of(PasswordAuditFields.INTERNAL_NODE_ATTRIBUTE, "true");
        assertThat(PasswordAuditFields.allNodesSupport(nodes(node(upgraded), node(Map.of()))), is(false));
    }

    @Test
    public void nodeAttributeIsSetByThePlugin() {
        assertThat(PasswordAuditFields.nodeAttributeSettings(Settings.EMPTY).getAsBoolean(SETTING, false), is(true));
        assertThat(
            PasswordAuditFields.nodeAttributeSettings(Settings.builder().put(SETTING, true).build()).getAsBoolean(SETTING, false),
            is(true)
        );
    }

    @Test
    public void nodeAttributeCannotBeConfiguredByTheOperator() {
        assertThrows(
            IllegalArgumentException.class,
            () -> PasswordAuditFields.nodeAttributeSettings(Settings.builder().put(SETTING, false).build())
        );
    }
}
