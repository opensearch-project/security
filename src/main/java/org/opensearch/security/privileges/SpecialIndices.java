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
package org.opensearch.security.privileges;

import java.util.Collection;

import org.opensearch.common.settings.Settings;
import org.opensearch.indices.SystemIndexRegistry;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecurityIndexIdentity;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.security.user.User;

/**
 * Contains information regarding system indices and other specially handled indices
 */
public class SpecialIndices {
    private final SecurityIndexIdentity securityIndex;
    private final WildcardMatcher manuallyConfiguredSystemIndexMatcher;

    public SpecialIndices(Settings settings) {
        this.securityIndex = new SecurityIndexIdentity(settings);
        this.manuallyConfiguredSystemIndexMatcher = WildcardMatcher.from(
            settings.getAsList(ConfigConstants.SECURITY_SYSTEM_INDICES_KEY, ConfigConstants.SECURITY_SYSTEM_INDICES_DEFAULT)
        );
    }

    public boolean isUniversallyDeniedIndex(String index) {
        return securityIndex.isSecurityIndex(index);
    }

    public boolean isSystemIndex(String index) {
        return this.manuallyConfiguredSystemIndexMatcher.test(index) || SystemIndexRegistry.matchesSystemIndexPattern(index);
    }

    /**
     * Tells whether every index is a system index that the plugin of a plugin subject registered.
     *
     * @param user the user of the request
     * @param indices the indices of the request
     * @return true if the user is a plugin subject and the set is not empty and holds only its system indices
     */
    public static boolean ownsAllSystemIndices(User user, Collection<String> indices) {
        if (user == null || !user.isPluginUser() || indices.isEmpty()) {
            return false;
        }
        return indices.stream().allMatch(SystemIndexRegistry.getPluginSystemIndexPredicate(user.getPluginName()));
    }

}
