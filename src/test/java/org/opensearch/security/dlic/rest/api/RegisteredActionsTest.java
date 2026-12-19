/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlic.rest.api;

import java.util.List;

import org.junit.Test;

import org.opensearch.action.ActionModule.DynamicActionRegistry;
import org.opensearch.extensions.rest.RestSendToExtensionAction;
import org.opensearch.rest.NamedRoute;
import org.opensearch.rest.RestRequest.Method;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

public class RegisteredActionsTest {
    @Test
    public void returnsIndependentSortedSnapshotsOfCurrentRoutes() {
        var registry = new DynamicActionRegistry();
        var actions = new RegisteredActions();
        actions.initialize(registry);
        assertTrue(actions.names().isEmpty());

        var beta = new NamedRoute.Builder().method(Method.GET).path("/beta").uniqueName("beta").build();
        var alpha = new NamedRoute.Builder().method(Method.GET).path("/alpha").uniqueName("alpha").build();
        registry.registerDynamicRoute(beta, mock(RestSendToExtensionAction.class));
        registry.registerDynamicRoute(alpha, mock(RestSendToExtensionAction.class));
        var snapshot = actions.names();
        assertEquals(List.of("alpha", "beta"), List.copyOf(snapshot));

        registry.unregisterDynamicRoute(beta);
        assertEquals(List.of("alpha"), List.copyOf(actions.names()));
        registry.unregisterDynamicRoute(alpha);
        assertTrue(actions.names().isEmpty());
        assertEquals(List.of("alpha", "beta"), List.copyOf(snapshot));
    }
}
