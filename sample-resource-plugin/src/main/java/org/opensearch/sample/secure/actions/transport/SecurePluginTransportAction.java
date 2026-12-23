/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.sample.secure.actions.transport;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.action.admin.cluster.health.ClusterHealthAction;
import org.opensearch.action.admin.cluster.health.ClusterHealthRequest;
import org.opensearch.action.admin.cluster.state.ClusterStateAction;
import org.opensearch.action.admin.cluster.state.ClusterStateRequest;
import org.opensearch.action.admin.indices.create.CreateIndexAction;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.ingest.GetPipelineAction;
import org.opensearch.action.ingest.GetPipelineRequest;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.sample.secure.actions.rest.create.SecurePluginAction;
import org.opensearch.sample.secure.actions.rest.create.SecurePluginRequest;
import org.opensearch.sample.secure.actions.rest.create.SecurePluginResponse;
import org.opensearch.sample.utils.PluginClient;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

/**
 * Transport action for creating a new resource.
 */
public class SecurePluginTransportAction extends HandledTransportAction<SecurePluginRequest, SecurePluginResponse> {
    private static final Logger log = LogManager.getLogger(SecurePluginTransportAction.class);

    /**
     * Searches all documents of the plugin's own system index and returns the hit count; test only, a real plugin must not.
     */
    public static final String SEARCH_ALL_DOCUMENTS = "search_all_documents";

    /**
     * Sends a second search from the listener of an all-documents search and returns its hit count, to show that the
     * listener runs in the caller's context.
     */
    public static final String SEARCH_FROM_ALL_DOCUMENTS_LISTENER = "search_from_all_documents_listener";

    private final PluginClient pluginClient;
    private final Client client;

    @Inject
    public SecurePluginTransportAction(
        TransportService transportService,
        ActionFilters actionFilters,
        PluginClient pluginClient,
        Client client
    ) {
        super(SecurePluginAction.NAME, transportService, actionFilters, SecurePluginRequest::new);
        this.pluginClient = pluginClient;
        this.client = client;
    }

    @Override
    protected void doExecute(Task task, SecurePluginRequest request, ActionListener<SecurePluginResponse> listener) {
        runAction(request, listener);
    }

    private void runAction(SecurePluginRequest request, ActionListener<SecurePluginResponse> listener) {
        String action = request.getAction();
        if (ClusterHealthAction.NAME.equals(action)) {
            pluginClient.execute(
                ClusterHealthAction.INSTANCE,
                new ClusterHealthRequest(),
                ActionListener.wrap(
                    clusterHealthResponse -> listener.onResponse(
                        new SecurePluginResponse(
                            String.valueOf(clusterHealthResponse.toXContent(XContentFactory.jsonBuilder(), ToXContent.EMPTY_PARAMS))
                        )
                    ),
                    listener::onFailure
                )
            );
            return;
        } else if (ClusterStateAction.NAME.equals(action)) {
            String index = request.getIndex();
            pluginClient.execute(
                ClusterStateAction.INSTANCE,
                new ClusterStateRequest().indices(index),
                ActionListener.wrap(
                    clusterStateResponse -> listener.onResponse(new SecurePluginResponse(clusterStateResponse.toString())),
                    listener::onFailure
                )
            );
            return;
        } else if (CreateIndexAction.NAME.equals(action)) {
            String index = request.getIndex();
            pluginClient.execute(
                CreateIndexAction.INSTANCE,
                new CreateIndexRequest(index),
                ActionListener.wrap(
                    createIndexResponse -> listener.onResponse(
                        new SecurePluginResponse(
                            String.valueOf(createIndexResponse.toXContent(XContentFactory.jsonBuilder(), ToXContent.EMPTY_PARAMS))
                        )
                    ),
                    listener::onFailure
                )
            );
            return;
        } else if (GetPipelineAction.NAME.equals(action)) {
            pluginClient.execute(
                GetPipelineAction.INSTANCE,
                new GetPipelineRequest(),
                ActionListener.wrap(
                    getPipelineResponse -> listener.onResponse(
                        new SecurePluginResponse("number_of_pipelines: " + getPipelineResponse.pipelines().size())
                    ),
                    listener::onFailure
                )
            );
            return;
        } else if (SearchAction.NAME.equals(action)) {
            pluginClient.execute(SearchAction.INSTANCE, new SearchRequest(request.getIndex()), hitsListener(listener));
            return;
        }
        if (SEARCH_ALL_DOCUMENTS.equals(action)) {
            pluginClient.searchAllDocuments(new SearchRequest(request.getIndex()), hitsListener(listener));
            return;
        }
        if (SEARCH_FROM_ALL_DOCUMENTS_LISTENER.equals(action)) {
            pluginClient.searchAllDocuments(
                new SearchRequest(request.getIndex()),
                ActionListener.wrap(
                    allDocuments -> client.search(new SearchRequest(request.getIndex()), hitsListener(listener)),
                    listener::onFailure
                )
            );
            return;
        }

        listener.onResponse(new SecurePluginResponse("Unrecognized action: " + action));
    }

    private static ActionListener<SearchResponse> hitsListener(ActionListener<SecurePluginResponse> listener) {
        return ActionListener.map(
            listener,
            searchResponse -> new SecurePluginResponse("number_of_hits: " + searchResponse.getHits().getTotalHits().value())
        );
    }
}
