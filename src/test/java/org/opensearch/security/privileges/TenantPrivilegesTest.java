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

import org.junit.Test;

import org.opensearch.security.privileges.TenantPrivileges.ActionType;

import static org.junit.Assert.assertEquals;

public class TenantPrivilegesTest {
    @Test
    public void dashboardsReadActions() {
        assertEquals(ActionType.READ, ActionType.forDashboardsAction("indices:admin/get"));
        assertEquals(ActionType.READ, ActionType.forDashboardsAction("indices:data/read/get"));
        assertEquals(ActionType.READ, ActionType.forDashboardsAction("indices:data/read/search"));
        assertEquals(ActionType.READ, ActionType.forDashboardsAction("indices:data/read/msearch"));
        assertEquals(ActionType.READ, ActionType.forDashboardsAction("indices:data/read/mget"));
        assertEquals(ActionType.READ, ActionType.forDashboardsAction("indices:data/read/mget[shard]"));
    }

    @Test
    public void dashboardsRequiresWriteForOtherActionsIncludingUnlistedReads() {
        assertEquals(ActionType.WRITE, ActionType.forDashboardsAction("indices:data/write/index"));
        assertEquals(ActionType.WRITE, ActionType.forDashboardsAction("indices:data/read/other"));
    }
}
