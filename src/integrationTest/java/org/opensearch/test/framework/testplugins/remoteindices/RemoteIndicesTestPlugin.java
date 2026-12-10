/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 */
package org.opensearch.test.framework.testplugins.remoteindices;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.action.ActionType;
import org.opensearch.action.IndicesRequest;
import org.opensearch.action.OriginalIndices;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.action.support.TransportIndicesResolvingAction;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.metadata.OptionallyResolvedIndices;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.IndexScopedSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsFilter;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.Strings;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.plugins.ActionPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.rest.BaseRestHandler;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.action.RestToXContentListener;
import org.opensearch.tasks.Task;
import org.opensearch.transport.RemoteClusterService;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.node.NodeClient;

import static org.opensearch.rest.RestRequest.Method.GET;

/**
 * Stands in for a plugin action that reads the indices of other clusters itself, such as a query engine that plans
 * over remote indices: its request is a plain {@link IndicesRequest} that names {@code remote:index}, and its
 * transport action reports those names as remote through {@link TransportIndicesResolvingAction}. A twin action that
 * does not report them shows the behaviour for every other action. Both answer with the indices their request names
 * after the security filter, and read nothing.
 */
public class RemoteIndicesTestPlugin extends Plugin implements ActionPlugin {

    public static final ActionType<NamesResponse> DECLARING = new ActionType<>(
        "indices:data/read/remote_indices_test/declaring",
        NamesResponse::new
    );
    public static final ActionType<NamesResponse> PLAIN = new ActionType<>(
        "indices:data/read/remote_indices_test/plain",
        NamesResponse::new
    );

    public static class NamesRequest extends ActionRequest implements IndicesRequest.Replaceable {
        private String[] indices;

        public NamesRequest(String... indices) {
            this.indices = indices;
        }

        public NamesRequest(StreamInput in) throws IOException {
            super(in);
            this.indices = in.readStringArray();
        }

        @Override
        public void writeTo(StreamOutput out) throws IOException {
            super.writeTo(out);
            out.writeStringArray(indices);
        }

        @Override
        public String[] indices() {
            return indices;
        }

        @Override
        public IndicesRequest indices(String... indices) {
            this.indices = indices;
            return this;
        }

        @Override
        public IndicesOptions indicesOptions() {
            return IndicesOptions.strictExpandOpen();
        }

        @Override
        public ActionRequestValidationException validate() {
            return null;
        }
    }

    public static class NamesResponse extends ActionResponse implements ToXContentObject {
        private final String[] indices;

        public NamesResponse(String[] indices) {
            this.indices = indices;
        }

        public NamesResponse(StreamInput in) throws IOException {
            super(in);
            this.indices = in.readStringArray();
        }

        @Override
        public void writeTo(StreamOutput out) throws IOException {
            out.writeStringArray(indices);
        }

        @Override
        public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
            return builder.startObject().array("indices", indices).endObject();
        }
    }

    public static class TransportDeclaringAction extends HandledTransportAction<NamesRequest, NamesResponse>
        implements
            TransportIndicesResolvingAction<NamesRequest> {
        private final TransportService transportService;
        private final ClusterService clusterService;
        private final IndexNameExpressionResolver resolver;

        @Inject
        public TransportDeclaringAction(
            TransportService transportService,
            ActionFilters actionFilters,
            ClusterService clusterService,
            IndexNameExpressionResolver resolver
        ) {
            super(DECLARING.name(), transportService, actionFilters, NamesRequest::new);
            this.transportService = transportService;
            this.clusterService = clusterService;
            this.resolver = resolver;
        }

        @Override
        protected void doExecute(Task task, NamesRequest request, ActionListener<NamesResponse> listener) {
            listener.onResponse(new NamesResponse(request.indices()));
        }

        /** This cluster's indices, and the names of other clusters' indices as remote. */
        @Override
        public OptionallyResolvedIndices resolveIndices(NamesRequest request) {
            ClusterState state = clusterService.state();
            Map<String, OriginalIndices> groups = new HashMap<>(
                transportService.getRemoteClusterService()
                    .groupIndices(request.indicesOptions(), request.indices(), index -> resolver.hasIndexAbstraction(index, state))
            );
            OriginalIndices local = groups.remove(RemoteClusterService.LOCAL_CLUSTER_GROUP_KEY);
            ResolvedIndices.Local.Concrete concrete = local == null
                ? ResolvedIndices.Local.Concrete.empty()
                : resolver.concreteResolvedIndices(state, local);
            return ResolvedIndices.of(concrete).withRemoteIndices(groups);
        }
    }

    public static class TransportPlainAction extends HandledTransportAction<NamesRequest, NamesResponse> {
        @Inject
        public TransportPlainAction(TransportService transportService, ActionFilters actionFilters) {
            super(PLAIN.name(), transportService, actionFilters, NamesRequest::new);
        }

        @Override
        protected void doExecute(Task task, NamesRequest request, ActionListener<NamesResponse> listener) {
            listener.onResponse(new NamesResponse(request.indices()));
        }
    }

    /** {@code GET /_plugins/_remote_indices_test/{declaring|plain}/{index}} */
    public static class RestNamesAction extends BaseRestHandler {
        @Override
        public String getName() {
            return "remote_indices_test";
        }

        @Override
        public List<Route> routes() {
            return List.of(new Route(GET, "/_plugins/_remote_indices_test/{kind}/{index}"));
        }

        @Override
        protected RestChannelConsumer prepareRequest(RestRequest request, NodeClient client) {
            ActionType<NamesResponse> action = "declaring".equals(request.param("kind")) ? DECLARING : PLAIN;
            NamesRequest names = new NamesRequest(Strings.splitStringByCommaToArray(request.param("index")));
            return channel -> client.execute(action, names, new RestToXContentListener<>(channel));
        }
    }

    @Override
    public List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> getActions() {
        return List.of(
            new ActionHandler<>(DECLARING, TransportDeclaringAction.class),
            new ActionHandler<>(PLAIN, TransportPlainAction.class)
        );
    }

    @Override
    public List<RestHandler> getRestHandlers(
        Settings settings,
        RestController restController,
        ClusterSettings clusterSettings,
        IndexScopedSettings indexScopedSettings,
        SettingsFilter settingsFilter,
        IndexNameExpressionResolver indexNameExpressionResolver,
        Supplier<DiscoveryNodes> nodesInCluster
    ) {
        return List.of(new RestNamesAction());
    }
}
