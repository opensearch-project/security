/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.systemindex;

import org.junit.ClassRule;

import org.opensearch.test.framework.cluster.LocalCluster;

/**
 * Runs {@link InjectedRolesOverPluginSubjectTests} on a cluster that starts with the v4 privileges evaluator and user injection by REST header enabled.
 */
public class V4InjectUserInjectedRolesOverPluginSubjectTests extends InjectedRolesOverPluginSubjectTests {

    /**
     * The cluster under test.
     */
    @ClassRule
    public static final LocalCluster CLUSTER = newCluster("v4", true);

    /**
     * Creates the tests for {@link #CLUSTER}.
     */
    public V4InjectUserInjectedRolesOverPluginSubjectTests() {
        super(CLUSTER);
    }
}
