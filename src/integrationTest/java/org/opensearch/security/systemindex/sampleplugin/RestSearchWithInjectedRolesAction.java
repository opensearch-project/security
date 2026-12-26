/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.systemindex.sampleplugin;

import java.util.List;

import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.rest.BaseRestHandler;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.node.NodeClient;

import static java.util.Collections.singletonList;
import static org.opensearch.rest.RestRequest.Method.GET;

/**
 * Searches an index with injected roles while this plugin's subject is the user on the thread, as a job runner does
 * when it runs a job as its owner.
 */
public class RestSearchWithInjectedRolesAction extends BaseRestHandler {

    /**
     * The user and roles that the search injects, in the format of {@link ConfigConstants#OPENDISTRO_SECURITY_INJECTED_ROLES}.
     */
    public static final String INJECTED_USER_AND_ROLES = "job_owner|job_owner_role";

    private final Client client;
    private final PluginClient pluginClient;

    /**
     * Creates the action.
     *
     * @param client the client that sends the search with the context of the thread
     * @param pluginClient the client that holds this plugin's subject
     */
    public RestSearchWithInjectedRolesAction(Client client, PluginClient pluginClient) {
        this.client = client;
        this.pluginClient = pluginClient;
    }

    @Override
    public List<Route> routes() {
        return singletonList(new Route(GET, "/search-with-injected-roles/{index}"));
    }

    @Override
    public String getName() {
        return "test_search_with_injected_roles_action";
    }

    @Override
    public RestChannelConsumer prepareRequest(RestRequest request, NodeClient nodeClient) {
        String indexName = request.param("index");
        return channel -> {
            ActionListener<SearchResponse> listener = ActionListener.wrap(
                r -> channel.sendResponse(
                    new BytesRestResponse(RestStatus.OK, r.toXContent(channel.newBuilder(), ToXContent.EMPTY_PARAMS))
                ),
                e -> channel.sendResponse(new BytesRestResponse(RestStatus.FORBIDDEN, String.valueOf(e)))
            );
            ThreadContext threadContext = client.threadPool().getThreadContext();
            pluginClient.runAsSubject(() -> {
                // The same steps as InjectSecurity.injectRoles in common-utils
                try (ThreadContext.StoredContext ignored = threadContext.newStoredContext(true)) {
                    threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, INJECTED_USER_AND_ROLES);
                    client.search(new SearchRequest(indexName), listener);
                }
            });
        };
    }
}
