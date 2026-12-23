/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.sample.resource.feature.enabled;

import org.junit.ClassRule;

import org.opensearch.test.framework.cluster.LocalCluster;

/**
 * Runs {@link PluginSearchAllDocumentsTests} on a cluster that starts with the legacy privileges evaluator and system index protection disabled.
 */
public class LegacySystemIndexDisabledPluginSearchAllDocumentsTests extends PluginSearchAllDocumentsTests {

    /**
     * The cluster under test.
     */
    @ClassRule
    public static final LocalCluster CLUSTER = newCluster("legacy", false);

    /**
     * Creates the tests for {@link #CLUSTER}.
     */
    public LegacySystemIndexDisabledPluginSearchAllDocumentsTests() {
        super(CLUSTER, "legacy");
    }
}
