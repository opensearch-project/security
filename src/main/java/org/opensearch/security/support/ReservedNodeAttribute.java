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

package org.opensearch.security.support;

import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.common.settings.Settings;

/**
 * Node attributes that the plugin advertises to tell the cluster what a node can do, so that a feature can wait until every node
 * supports it. Decided by capability, not by version: a version comparison cannot tell a node that has the code from one of the
 * same version that does not.
 */
public final class ReservedNodeAttribute {

    private ReservedNodeAttribute() {}

    /**
     * The settings that make this node advertise {@code attribute}, for {@code Plugin#additionalSettings()}.
     *
     * <p>The attribute is reserved. Node settings from {@code opensearch.yml} override what a plugin adds, so an operator value
     * would silently win; anything other than the plugin's own value is therefore refused at startup.
     *
     * @param purpose what the attribute marks, completes "which sets it to ..." in the error message
     * @throws IllegalArgumentException if the node settings configure the attribute to anything but {@code true}
     */
    public static Settings settings(final Settings nodeSettings, final String attribute, final String purpose) {
        final String setting = "node.attr." + attribute;
        final String configured = nodeSettings.get(setting);
        if (configured != null && !"true".equals(configured)) {
            throw new IllegalArgumentException(
                "[" + setting + "] is internal to the security plugin, which sets it to " + purpose + "; it must not be configured"
            );
        }
        return Settings.builder().put(setting, true).build();
    }

    /**
     * True when every given node advertises {@code attribute}.
     */
    public static boolean allNodesAdvertise(final DiscoveryNodes nodes, final String attribute) {
        for (final DiscoveryNode node : nodes) {
            if (!"true".equals(node.getAttributes().get(attribute))) {
                return false;
            }
        }
        return true;
    }
}
