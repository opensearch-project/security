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

import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.support.ReservedNodeAttribute;

/**
 * Transitional: guards the internal user fields {@code created_at} and {@code password_changed_at}. Nodes that predate them
 * reject the whole internalusers document as it contains unknown properties, so the fields may only be written once every node
 * can read them.
 *
 * <p>Which nodes can is decided by capability, not by version: every node that reads the fields advertises
 * {@link #INTERNAL_NODE_ATTRIBUTE}, so a node without it is a pre-upgrade node, whatever release this lands in or is
 * backported to. A version comparison cannot tell a node that has this code from one of the same version that does not.
 */
public final class PasswordAuditFields {

    /**
     * Internal node attribute a node advertises when it reads the password audit fields. Set by the plugin, never by the
     * operator, hence {@code internal} in its name: see {@link #nodeAttributeSettings(Settings)}.
     */
    public static final String INTERNAL_NODE_ATTRIBUTE = "security.internal.password_audit_fields";

    private PasswordAuditFields() {}

    /**
     * The node attribute this node advertises, for {@code Plugin#additionalSettings()}, see {@link ReservedNodeAttribute}.
     *
     * @throws IllegalArgumentException if the node settings configure the attribute to anything but {@code true}
     */
    public static Settings nodeAttributeSettings(final Settings nodeSettings) {
        return ReservedNodeAttribute.settings(
            nodeSettings,
            INTERNAL_NODE_ATTRIBUTE,
            "mark nodes that read the internal user password audit fields"
        );
    }

    /**
     * True when every given node advertises {@link #INTERNAL_NODE_ATTRIBUTE}.
     */
    public static boolean allNodesSupport(final DiscoveryNodes nodes) {
        return ReservedNodeAttribute.allNodesAdvertise(nodes, INTERNAL_NODE_ATTRIBUTE);
    }
}
