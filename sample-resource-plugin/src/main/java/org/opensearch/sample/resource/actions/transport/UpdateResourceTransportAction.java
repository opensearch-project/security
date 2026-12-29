/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.sample.resource.actions.transport;

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.message.ParameterizedMessage;

import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.sample.SampleResource;
import org.opensearch.sample.resource.actions.rest.create.CreateResourceResponse;
import org.opensearch.sample.resource.actions.rest.create.UpdateResourceAction;
import org.opensearch.sample.resource.actions.rest.create.UpdateResourceRequest;
import org.opensearch.sample.utils.PluginClient;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;

import static org.opensearch.common.xcontent.XContentFactory.jsonBuilder;
import static org.opensearch.sample.utils.Constants.RESOURCE_INDEX_NAME;

/**
 * Transport action for updating a resource.
 */
public class UpdateResourceTransportAction extends HandledTransportAction<UpdateResourceRequest, CreateResourceResponse> {
    private static final Logger log = LogManager.getLogger(UpdateResourceTransportAction.class);

    private final TransportService transportService;
    private final PluginClient pluginClient;

    @Inject
    public UpdateResourceTransportAction(TransportService transportService, ActionFilters actionFilters, PluginClient pluginClient) {
        super(UpdateResourceAction.NAME, transportService, actionFilters, UpdateResourceRequest::new);
        this.transportService = transportService;
        this.pluginClient = pluginClient;
    }

    @Override
    protected void doExecute(Task task, UpdateResourceRequest request, ActionListener<CreateResourceResponse> listener) {
        if (request.getResourceId() == null || request.getResourceId().isEmpty()) {
            listener.onFailure(new IllegalArgumentException("Resource ID cannot be null or empty"));
            return;
        }
        // Check permission to resource
        updateResource(request, listener);
    }

    private void updateResource(UpdateResourceRequest request, ActionListener<CreateResourceResponse> listener) {
        String resourceId = request.getResourceId();
        SampleResource sample = request.getResource();
        // Workspace membership is server-controlled: because `workspaces` drives read AND write authorization, an
        // ordinary update MUST NOT be able to change it (otherwise a user could add a workspace where they hold a
        // stronger access level and escalate). Preserve the stored value and ignore any caller-supplied workspaces;
        // a real backend routes membership changes through an authorized associate/dissociate path. See
        // ResourceProvider#workspacesField. The group is kept for the same reason: the child inherits the group's
        // sharees, so a move changes who can access it. See ResourceProvider#parentIdField.
        pluginClient.get(new GetRequest(RESOURCE_INDEX_NAME, resourceId), ActionListener.wrap(getResponse -> {
            try {
                Set<String> existingWorkspaces = new HashSet<>();
                if (getResponse.isExists()
                    && getResponse.getSource() != null
                    && getResponse.getSource().get("workspaces") instanceof Collection<?> c) {
                    for (Object o : c) {
                        if (o != null) {
                            existingWorkspaces.add(o.toString());
                        }
                    }
                }
                sample.setWorkspaces(existingWorkspaces.isEmpty() ? null : existingWorkspaces);
                Object existingGroupId = getResponse.isExists() && getResponse.getSource() != null
                    ? getResponse.getSource().get("group_id")
                    : null;
                sample.setGroupId(existingGroupId == null ? null : existingGroupId.toString());

                try (XContentBuilder builder = jsonBuilder()) {
                    sample.toXContent(builder, ToXContent.EMPTY_PARAMS);

                    // because some plugins seem to treat update API calls as index request
                    IndexRequest ir = new IndexRequest(RESOURCE_INDEX_NAME).id(resourceId)
                        .setRefreshPolicy(WriteRequest.RefreshPolicy.WAIT_UNTIL) // WAIT_UNTIL because we don't want tests to fail, as they
                                                                                 // execute search right after update
                        .source(builder);
                    // Guard the rewrite with the version read above, so it cannot revert a concurrent move or membership change
                    if (getResponse.isExists()) {
                        ir.setIfSeqNo(getResponse.getSeqNo()).setIfPrimaryTerm(getResponse.getPrimaryTerm());
                    } else {
                        ir.opType(DocWriteRequest.OpType.CREATE);
                    }

                    log.debug("Update Request: {}", ir.toString());

                    pluginClient.index(
                        ir,
                        ActionListener.wrap(
                            updateResponse -> listener.onResponse(
                                new CreateResourceResponse("Resource " + sample.getName() + " updated successfully.")
                            ),
                            listener::onFailure
                        )
                    );
                }
            } catch (Exception e) {
                log.error(() -> new ParameterizedMessage("Failed to update resource: {}", resourceId), e);
                listener.onFailure(e);
            }
        }, listener::onFailure));
    }
}
