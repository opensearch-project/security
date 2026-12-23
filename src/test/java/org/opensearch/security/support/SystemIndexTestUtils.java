/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.support;

import java.util.Arrays;
import java.util.Map;
import java.util.stream.Collectors;

import org.opensearch.indices.SystemIndexDescriptor;
import org.opensearch.indices.SystemIndices;

/**
 * Registers system indices of test plugins in the static core registry, which tests must reset afterwards.
 */
public final class SystemIndexTestUtils {

    private SystemIndexTestUtils() {}

    /**
     * Registers the system index patterns of one plugin and removes those of all other plugins.
     *
     * @param pluginClassName the plugin's class name
     * @param patterns the plugin's system index patterns
     */
    public static void registerPluginIndexPatterns(String pluginClassName, String... patterns) {
        registerPluginIndexPatterns(Map.of(pluginClassName, patterns));
    }

    /**
     * Registers the system index patterns of several plugins and removes those of all other plugins.
     *
     * @param patternsByPlugin the system index patterns by plugin class name
     */
    public static void registerPluginIndexPatterns(Map<String, String[]> patternsByPlugin) {
        new SystemIndices(
            patternsByPlugin.entrySet()
                .stream()
                .collect(
                    Collectors.toMap(
                        Map.Entry::getKey,
                        entry -> Arrays.stream(entry.getValue()).map(pattern -> new SystemIndexDescriptor(pattern, "test")).toList()
                    )
                )
        );
    }

    /**
     * Removes every registered system index.
     */
    public static void reset() {
        new SystemIndices(Map.of());
    }
}
