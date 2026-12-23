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
 * Runs {@link PluginSearchAllDocumentsTests} on a cluster that starts with the v4 privileges evaluator and system index protection disabled.
 */
public class V4SystemIndexDisabledPluginSearchAllDocumentsTests extends PluginSearchAllDocumentsTests {

    /**
     * The cluster under test.
     */
    @ClassRule
    public static final LocalCluster CLUSTER = newCluster("v4", false);

    /**
     * Creates the tests for {@link #CLUSTER}.
     */
    public V4SystemIndexDisabledPluginSearchAllDocumentsTests() {
        super(CLUSTER, "v4");
    }
}
