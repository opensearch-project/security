/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.io.IOException;
import java.util.Set;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.index.engine.Engine;
import org.opensearch.index.shard.IndexingOperationListener;
import org.opensearch.security.resources.sharing.CreatedBy;
import org.opensearch.security.resources.sharing.ResourceSharing;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.spi.resources.ResourceProvider;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

/**
 * This class implements an index operation listener for operations performed on resources stored in plugin's indices.
 */
public class ResourceIndexListener implements IndexingOperationListener {

    private static final Logger log = LogManager.getLogger(ResourceIndexListener.class);
    private final ResourceSharingIndexHandler resourceSharingIndexHandler;

    private final ThreadPool threadPool;
    private final ResourcePluginInfo resourcePluginInfo;

    private final OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting;

    public ResourceIndexListener(
        ThreadPool threadPool,
        Client client,
        ResourcePluginInfo resourcePluginInfo,
        OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting
    ) {
        this.threadPool = threadPool;
        this.resourceSharingIndexHandler = new ResourceSharingIndexHandler(client, threadPool, resourcePluginInfo);
        this.resourcePluginInfo = resourcePluginInfo;
        this.resourceSharingEnabledSetting = resourceSharingEnabledSetting;
    }

    /**
     * Creates a resource sharing entry for the newly created resource.
     */
    @Override
    public void postIndex(ShardId shardId, Engine.Index index, Engine.IndexResult result) {

        if (!resourceSharingEnabledSetting.getDynamicSettingValue()) {
            // feature is disabled
            return;
        }
        String resourceIndex = shardId.getIndexName();

        // Every type on an index is protected or none is, so this check covers the document's own type
        if (!resourcePluginInfo.getResourceIndicesForProtectedTypes().contains(resourceIndex)) {
            return;
        }

        log.debug("postIndex called on {}", resourceIndex);

        String resourceId = index.id();
        // Records are written from the primary only, so a replica need not classify the document
        if (!index.origin().equals(Engine.Operation.Origin.PRIMARY)) {
            log.debug("Skipping resource sharing entry creation for {} as this operation was on a replica shard", resourceId);
            return;
        }

        ResourceProvider provider = resourcePluginInfo.getResourceProviderForIndexOp(resourceIndex, index);
        if (provider == null) {
            log.debug("Document {} in index {} is not of any registered resource type; skipping", resourceId, resourceIndex);
            return;
        }
        String resourceType = provider.resourceType();

        if (!result.isCreated()) {
            // Restore all_shared_principals on the resource doc (guards against a direct write tampering with it).
            ActionListener<Void> listener = ActionListener.wrap(unused -> {
                log.debug(
                    "postIndex: Successfully updated the resource visibility for resource {} within index {}",
                    resourceId,
                    resourceIndex
                );
            },
                e -> log.warn(
                    "postIndex: Failed to restore the resource visibility for resource {} within index {}",
                    resourceId,
                    resourceIndex,
                    e
                )
            );
            ActionListener<Boolean> workspacesListener = ActionListener.wrap(
                changed -> log.debug("postIndex: workspace reconcile for {} changed={}", resourceId, changed),
                e -> log.warn("postIndex: failed to reconcile workspaces for {}: {}", resourceId, e.getMessage())
            );
            // The sharing record's workspaces follow the doc's current set; the op's seq_no is the monotonic guard
            String workspacesField = ResourcePluginInfo.declaredWorkspacesField(provider);
            Set<String> currentWorkspaces = workspacesField == null
                ? null
                : ResourcePluginInfo.extractMultiValuedFieldFromIndexOp(workspacesField, index);
            // The sharing record's parent follows the doc's current parent, so a moved child stops inheriting the old one
            String parentIdField = provider.parentType() == null ? null : provider.parentIdField();
            String parentId = parentIdField == null ? null : ResourcePluginInfo.extractFieldFromIndexOp(parentIdField, index);
            ActionListener<Boolean> parentListener = ActionListener.wrap(
                changed -> log.debug("postIndex: parent reconcile for {} changed={}", resourceId, changed),
                e -> log.error("postIndex: failed to set the parent of {} in its sharing record to {}", resourceId, parentId, e)
            );
            ResourceVersion written = result.getResultType() == Engine.Result.Type.SUCCESS
                ? new ResourceVersion(result.getSeqNo(), result.getTerm())
                : ResourceVersion.UNKNOWN;
            // A write with a known version guards the restore with it; any other write reads the document version first
            if (written.isKnown()) {
                this.resourceSharingIndexHandler.syncAfterResourceUpdate(
                    new ResourceSharingIndexHandler.ResourceUpdate(
                        resourceIndex,
                        resourceId,
                        written,
                        ResourcePluginInfo.extractMultiValuedFieldFromIndexOp(
                            ResourceSharingIndexHandler.ALL_SHARED_PRINCIPALS_FIELD,
                            index
                        ),
                        currentWorkspaces,
                        parentIdField,
                        provider.parentType(),
                        parentId
                    ),
                    listener,
                    workspacesListener,
                    parentListener
                );
                return;
            }
            this.resourceSharingIndexHandler.fetchAndUpdateResourceVisibility(resourceId, resourceIndex, ResourceVersion.UNKNOWN, listener);
            if (currentWorkspaces != null) {
                this.resourceSharingIndexHandler.reconcileWorkspaces(
                    resourceIndex,
                    resourceId,
                    currentWorkspaces,
                    result.getSeqNo(),
                    workspacesListener
                );
            }
            // A write that did not succeed did not change the document, so it must not move the record's parent
            if (parentIdField != null && result.getResultType() == Engine.Result.Type.SUCCESS) {
                this.resourceSharingIndexHandler.reconcileParent(
                    resourceIndex,
                    resourceId,
                    parentIdField,
                    provider.parentType(),
                    parentId,
                    parentListener
                );
            }
            return;
        }

        final User user = (User) threadPool.getThreadContext().getPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER);

        final String parentType = provider.parentType();
        final String parentId = (parentType != null) ? ResourcePluginInfo.extractFieldFromIndexOp(provider.parentIdField(), index) : null;

        ActionListener<ResourceSharing> listener = ActionListener.wrap(
            entry -> log.debug(
                "postIndex: Successfully created a resource sharing entry {} for resource {} within index {}",
                entry,
                resourceId,
                resourceIndex
            ),
            e -> log.warn("postIndex: Failed to create a resource sharing entry for resource {}: {}", resourceId, e.getMessage())
        );

        if (user != null) {
            try {
                // User.getRequestedTenant() is null if multi-tenancy is disabled
                ResourceSharing.Builder builder = ResourceSharing.builder()
                    .resourceId(resourceId)
                    .resourceType(resourceType)
                    .tenant(user.getRequestedTenant())
                    .createdBy(new CreatedBy(user.getName()));
                if (parentType != null) {
                    builder.parentType(parentType).parentId(parentId);
                }
                // Stamp the resource's workspaces onto the sharing record (used by the write-path access-level
                // fan-out). Providers that declare no workspaces field are unaffected.
                String workspacesField = ResourcePluginInfo.declaredWorkspacesField(provider);
                if (workspacesField != null) {
                    builder.workspaces(ResourcePluginInfo.extractMultiValuedFieldFromIndexOp(workspacesField, index));
                }
                this.resourceSharingIndexHandler.indexResourceSharing(
                    resourceIndex,
                    builder.build(),
                    new ResourceVersion(result.getSeqNo(), result.getTerm()),
                    listener
                );
            } catch (IOException e) {
                log.warn("Failed to create a resource sharing entry for resource: {}", resourceId, e);
            }
            return;
        }

        // No authenticated user in the thread context. This happens when the
        // resource is written under a plugin/system subject (e.g. reporting's
        // on-demand report instances via PluginClient, or scheduled jobs running
        // under job-scheduler). For child resources we can still create the
        // sharing entry by inheriting ownership from the parent's sharing record;
        // for standalone resources there is nothing to attribute the entry to.
        if (parentType == null || parentId == null) {
            log.warn(
                "Skipping resource-sharing entry creation for resource {} in index {}: no authenticated user found in the thread "
                    + "context and the resource does not declare a parent to inherit ownership from. The resource will not be "
                    + "visible through resource-sharing APIs.",
                resourceId,
                resourceIndex
            );
            return;
        }

        final String parentResourceIndex = resourcePluginInfo.indexByType(parentType);
        if (parentResourceIndex == null) {
            log.warn(
                "Skipping resource-sharing entry creation for resource {} in index {}: parent type {} has no registered resource index.",
                resourceId,
                resourceIndex,
                parentType
            );
            return;
        }

        this.resourceSharingIndexHandler.fetchSharingInfo(parentResourceIndex, parentId, ActionListener.wrap(parentSharing -> {
            if (parentSharing == null) {
                log.warn(
                    "Skipping resource-sharing entry creation for resource {} in index {}: no sharing record found for parent {} ({}).",
                    resourceId,
                    resourceIndex,
                    parentId,
                    parentType
                );
                return;
            }
            ResourceSharing.Builder childBuilder = ResourceSharing.builder()
                .resourceId(resourceId)
                .resourceType(resourceType)
                .tenant(parentSharing.getTenant())
                .createdBy(parentSharing.getCreatedBy())
                .parentType(parentType)
                .parentId(parentId);
            // Stamp the child's own workspaces onto its record; ownership is still inherited from the parent above.
            String childWorkspacesField = ResourcePluginInfo.declaredWorkspacesField(provider);
            if (childWorkspacesField != null) {
                childBuilder.workspaces(ResourcePluginInfo.extractMultiValuedFieldFromIndexOp(childWorkspacesField, index));
            }
            // The parent read above widens the window for a later write, so the field write reads the version itself
            this.resourceSharingIndexHandler.indexResourceSharing(resourceIndex, childBuilder.build(), listener);
        },
            e -> log.warn(
                "Failed to create a resource sharing entry for child resource {} in index {}: could not fetch parent {} sharing record: {}",
                resourceId,
                resourceIndex,
                parentId,
                e.getMessage()
            )
        ));
    }

    /**
     * Deletes the resource sharing entry for the deleted resource.
     */
    @Override
    public void postDelete(ShardId shardId, Engine.Delete delete, Engine.DeleteResult result) {
        if (!resourceSharingEnabledSetting.getDynamicSettingValue()) {
            // feature is disabled
            return;
        }
        String resourceIndex = shardId.getIndexName();

        // Gated per index because a delete has no document to classify
        if (!resourcePluginInfo.getResourceIndicesForProtectedTypes().contains(resourceIndex)) {
            return;
        }

        log.debug("postDelete called on {}", resourceIndex);

        String resourceId = delete.id();
        this.resourceSharingIndexHandler.deleteResourceSharingRecord(resourceId, resourceIndex, ActionListener.wrap(deleted -> {
            if (deleted) {
                log.debug("Successfully deleted resource sharing entry for resource {}", resourceId);
            } else {
                log.debug("No resource sharing entry found for resource {}", resourceId);
            }
        }, exception -> log.error("Failed to delete resource sharing entry for resource {}", resourceId, exception)));
    }
}
