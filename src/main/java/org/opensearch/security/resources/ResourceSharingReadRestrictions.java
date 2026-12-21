/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.google.common.collect.ImmutableMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.privileges.dlsfls.IndexToRuleMap;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.HeaderHelper;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.security.user.User;

/**
 * The restrictions of resource sharing on reads of resource indices.
 *
 * <p>Resource indices are system indices, which users cannot read directly. Plugins read them with internal or plugin
 * requests on behalf of the authenticated user. Resource sharing limits such reads to the resources shared with that
 * user. The requests of users are subject to the DLS, FLS and field masking rules of their roles instead.
 */
public class ResourceSharingReadRestrictions {
    private static final Logger LOGGER = LogManager.getLogger(ResourceSharingReadRestrictions.class);

    private final ThreadContext threadContext;
    private final AdminDNs adminDNs;
    private final ResourcePluginInfo resourcePluginInfo;
    private final OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting;
    private final NamedXContentRegistry xContentRegistry;

    public ResourceSharingReadRestrictions(
        ThreadContext threadContext,
        AdminDNs adminDNs,
        ResourcePluginInfo resourcePluginInfo,
        OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting,
        NamedXContentRegistry xContentRegistry
    ) {
        this.threadContext = threadContext;
        this.adminDNs = adminDNs;
        this.resourcePluginInfo = resourcePluginInfo;
        this.resourceSharingEnabledSetting = resourceSharingEnabledSetting;
        this.xContentRegistry = xContentRegistry;
    }

    /**
     * Returns the restrictions of the current request on {@code concreteIndices}: the documents of the resource indices of
     * protected types are limited to the resources shared with the authenticated user; other indices are unrestricted.
     * Returns an empty optional if resource sharing does not restrict the current request, see
     * {@link #hasAnyRestrictions()}.
     */
    public Optional<IndexToRuleMap<DlsRestriction>> getRestrictions(Collection<String> concreteIndices) {
        User user = authenticatedUserOfCurrentRequest();
        if (user == null) {
            return Optional.empty();
        }

        List<String> principals = new ArrayList<>();
        principals.add("public"); // matches resources shared via general_access
        principals.add("user:" + user.getName()); // owner

        // Security roles (OpenSearch Security roles)
        if (user.getSecurityRoles() != null) {
            user.getSecurityRoles().forEach(r -> principals.add("role:" + r));
        }

        // Backend roles (LDAP/SAML/etc)
        if (user.getRoles() != null) {
            user.getRoles().forEach(br -> principals.add("backend:" + br));
        }

        // Workspace visibility is expressed as a separate clause on the resource's own `workspaces` field (which OSD
        // maintains), rather than by denormalizing workspace:<id> into all_shared_principals. Membership comes from
        // ResourceSharingExtension.resolveWorkspacesForUser, whose SPI contract requires a trusted, server-set,
        // I/O-free source (see that interface's javadoc). Filtering the live field means associate/dissociate are
        // reflected automatically. If no extension implements the resolver, the set is empty and the clause is omitted.
        Set<String> userWorkspaces = resourcePluginInfo.resolveWorkspacesForUser(user);

        // The workspaces clause targets the field each provider actually declares (workspacesField()), resolved per
        // index — not a hardcoded name — so it matches the field ingestion reads. Built per index accordingly.
        WildcardMatcher resourceIndices = WildcardMatcher.from(resourcePluginInfo.getResourceIndicesForProtectedTypes());
        Map<String, DlsRestriction> restrictions = new LinkedHashMap<>();
        for (String index : concreteIndices) {
            restrictions.put(
                index,
                resourceIndices.test(index)
                    ? buildRestriction(principals, resourcePluginInfo.workspacesFieldForIndex(index), userWorkspaces)
                    : DlsRestriction.NONE
            );
        }
        return Optional.of(new IndexToRuleMap<>(ImmutableMap.copyOf(restrictions)));
    }

    /**
     * Returns whether resource sharing can restrict the current request. This is the case for an internal or plugin
     * request on behalf of an authenticated user who is not an admin, if resource sharing is enabled and protected types
     * exist.
     */
    public boolean hasAnyRestrictions() {
        return authenticatedUserOfCurrentRequest() != null && resourcePluginInfo.getResourceIndicesForProtectedTypes().isEmpty() == false;
    }

    /** Returns whether all {@code concreteIndices} are resource indices of protected types. */
    public boolean areAllResourceIndices(Collection<String> concreteIndices) {
        return WildcardMatcher.from(resourcePluginInfo.getResourceIndicesForProtectedTypes()).matchAll(concreteIndices);
    }

    /**
     * Returns the authenticated user of the current request if resource sharing restricts it, otherwise null.
     */
    private User authenticatedUserOfCurrentRequest() {
        if (resourceSharingEnabledSetting.getDynamicSettingValue() == false || !HeaderHelper.isInternalOrPluginRequest(threadContext)) {
            return null;
        }
        User user = (User) threadContext.getPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER);
        if (user == null || adminDNs.isAdmin(user)) {
            return null;
        }
        return user;
    }

    /**
     * Builds the per-index DLS restriction: a doc is visible if it is shared with one of the user's principals OR (when
     * the index declares a workspaces field and the user has workspace access) it belongs to one of the user's
     * workspaces — {@code bool.should[ terms(all_shared_principals), terms(<workspacesField>) ]}, min_should_match=1.
     */
    private DlsRestriction buildRestriction(List<String> principals, String workspacesField, Set<String> userWorkspaces) {
        try {
            XContentBuilder builder = XContentFactory.jsonBuilder();
            builder.startObject().startObject("bool").startArray("should");
            builder.startObject()
                .startObject("terms")
                .array(ResourceSharingIndexHandler.ALL_SHARED_PRINCIPALS_FIELD, principals.toArray())
                .endObject()
                .endObject();
            if (workspacesField != null && !userWorkspaces.isEmpty()) {
                builder.startObject().startObject("terms").array(workspacesField, userWorkspaces.toArray()).endObject().endObject();
            }
            builder.endArray().field("minimum_should_match", 1).endObject().endObject();

            return new DlsRestriction(List.of(DocumentPrivileges.getRenderedDlsQuery(xContentRegistry, builder.toString())));
        } catch (IOException e) {
            LOGGER.warn("Received error while applying resource restrictions.", e);
            return DlsRestriction.FULL;
        }
    }
}
