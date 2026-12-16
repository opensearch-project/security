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

package org.opensearch.security.auditlog.impl;

import java.util.Collection;
import java.util.Collections;
import java.util.Set;

import com.google.common.collect.ImmutableSet;

public enum AuditCategory {
    BAD_HEADERS,
    FAILED_LOGIN,
    MISSING_PRIVILEGES,
    GRANTED_PRIVILEGES,
    OPENDISTRO_SECURITY_INDEX_ATTEMPT,
    SSL_EXCEPTION,
    AUTHENTICATED,
    INDEX_EVENT,
    COMPLIANCE_DOC_READ,
    COMPLIANCE_DOC_WRITE,
    COMPLIANCE_EXTERNAL_CONFIG,
    COMPLIANCE_INTERNAL_CONFIG_READ,
    COMPLIANCE_INTERNAL_CONFIG_WRITE,
    CLUSTER_SETTINGS_CHANGED,
    INDEX_SETTINGS_CHANGED,
    API_TOKEN_WRITE,
    REQUEST_AUDIT,
    TRANSPORT_AUDIT,
    RESOURCE_ACCESS_GRANTED,
    RESOURCE_ACCESS_DENIED,
    RESOURCE_SHARING_CHANGED,
    // Appended at the end so existing ordinals are unchanged. One record per completed PPL query.
    QUERY_COMPLETED;

    /**
     * Categories that require an authentication/authorization layer to produce events.
     * These will never fire in SSL-only or disabled modes.
     */
    public static final Set<AuditCategory> AUTH_ONLY_CATEGORIES = ImmutableSet.of(
        AUTHENTICATED,
        FAILED_LOGIN,
        GRANTED_PRIVILEGES,
        MISSING_PRIVILEGES,
        OPENDISTRO_SECURITY_INDEX_ATTEMPT,
        API_TOKEN_WRITE,
        RESOURCE_ACCESS_GRANTED,
        RESOURCE_ACCESS_DENIED,
        RESOURCE_SHARING_CHANGED
    );

    public static Set<AuditCategory> parse(final Collection<String> categories) {
        if (categories.isEmpty()) return Collections.emptySet();
        if (categories.size() == 1 && "NONE".equalsIgnoreCase(categories.iterator().next())) {
            return Collections.emptySet();
        }

        return categories.stream().map(String::toUpperCase).map(AuditCategory::valueOf).collect(ImmutableSet.toImmutableSet());
    }
}
