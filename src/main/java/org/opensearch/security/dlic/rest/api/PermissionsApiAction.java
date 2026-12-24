/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlic.rest.api;

import java.util.ArrayList;
import java.util.List;

import org.opensearch.cluster.service.ClusterService;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.threadpool.ThreadPool;

import static org.opensearch.security.dlic.rest.api.Responses.ok;
import static org.opensearch.security.dlic.rest.support.Utils.addRoutesPrefix;

/**
 * {@code GET /_plugins/_security/api/permissions} uses the roles API's GET authorization policy,
 * including configured endpoint restrictions. The response contains the serving node's {@code node_id},
 * {@code scope} set to {@code node}, and three sorted arrays of unique names from that node's action
 * registry at request time: {@code cluster_permissions} and {@code index_permissions} (partitioned by
 * the role-validation rule via {@code PrivilegesEvaluator#isClusterPermission}), and
 * {@code registered_actions} (all registered action names).
 * <p>
 * Discovery does not evaluate the caller's effective permissions. It excludes transport-only handlers,
 * action groups, and Security virtual permissions.
 */
public class PermissionsApiAction extends AbstractApiAction {
    public PermissionsApiAction(
        ClusterService clusterService,
        ThreadPool threadPool,
        SecurityApiDependencies dependencies,
        RegisteredActions registeredActions
    ) {
        super(Endpoint.ROLES, clusterService, threadPool, dependencies);
        requestHandlersBuilder.allMethodsNotImplemented()
            .override(Method.GET, (channel, request, client) -> ok(channel, (builder, params) -> {
                final var evaluator = dependencies.privilegesConfiguration().privilegesEvaluator();
                final var actions = registeredActions.names();
                final List<String> clusterPermissions = new ArrayList<>();
                final List<String> indexPermissions = new ArrayList<>();
                for (String action : actions) {
                    if (evaluator.isClusterPermission(action)) {
                        clusterPermissions.add(action);
                    } else {
                        indexPermissions.add(action);
                    }
                }
                builder.startObject();
                builder.field("node_id", clusterService.localNode().getId());
                builder.field("scope", "node");
                builder.field("cluster_permissions", clusterPermissions);
                builder.field("index_permissions", indexPermissions);
                builder.field("registered_actions", actions);
                return builder.endObject();
            }));
    }

    @Override
    public List<Route> routes() {
        return addRoutesPrefix(List.of(new Route(Method.GET, "/permissions")));
    }

    @Override
    protected CType<?> getConfigType() {
        return null;
    }
}
