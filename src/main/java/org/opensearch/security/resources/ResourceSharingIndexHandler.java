/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security.resources;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.ResourceNotFoundException;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.DocWriteResponse;
import org.opensearch.action.StepListener;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsRequest;
import org.opensearch.action.admin.indices.refresh.RefreshRequest;
import org.opensearch.action.admin.indices.refresh.RefreshResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.ClearScrollRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchScrollRequest;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.AbstractRunnable;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.LoggingDeprecationHandler;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.common.xcontent.support.XContentMapValues;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.Strings;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.engine.DocumentMissingException;
import org.opensearch.index.engine.VersionConflictEngineException;
import org.opensearch.index.query.AbstractQueryBuilder;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.MatchAllQueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.Scroll;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.fetch.subphase.FetchSourceContext;
import org.opensearch.security.resources.api.share.ShareAction;
import org.opensearch.security.resources.sharing.Recipient;
import org.opensearch.security.resources.sharing.ResourceSharing;
import org.opensearch.security.resources.sharing.ShareWith;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import static org.opensearch.common.xcontent.XContentFactory.jsonBuilder;
import static org.opensearch.core.xcontent.DeprecationHandler.THROW_UNSUPPORTED_OPERATION;

/**
 * This class handles the creation and management of the resource sharing index.
 * It provides methods to create the index, index resource sharing entries along with updates and deletion, retrieve shared resources.
 */
public class ResourceSharingIndexHandler {

    private static final Logger LOGGER = LogManager.getLogger(ResourceSharingIndexHandler.class);

    // Monotonic guard: seq_no of the source-document write last reconciled onto the sharing record's workspaces.
    private static final String WORKSPACES_SEQ_NO_FIELD = "workspaces_seq_no";

    /** The resource-document field that holds the principals a resource is visible to. */
    public static final String ALL_SHARED_PRINCIPALS_FIELD = "all_shared_principals";
    // Attempts for a write guarded by optimistic concurrency that lost to a concurrent write: the share/patch record
    // write and the all_shared_principals write.
    private static final int SHARING_UPDATE_MAX_ATTEMPTS = 5;
    // Bounded retry for reconcile: covers the window where the sharing record is still being created asynchronously,
    // and re-reads after a lost optimistic-concurrency compare-and-set.
    private static final int WORKSPACE_RECONCILE_MAX_ATTEMPTS = 5;
    // Delay before a scheduled retry.
    private static final TimeValue CONFLICT_RETRY_DELAY = TimeValue.timeValueMillis(100);

    private final Client client;

    private final ThreadPool threadPool;
    private final ResourcePluginInfo resourcePluginInfo;

    @Inject
    public ResourceSharingIndexHandler(final Client client, final ThreadPool threadPool, final ResourcePluginInfo resourcePluginInfo) {
        this.client = client;
        this.threadPool = threadPool;
        this.resourcePluginInfo = resourcePluginInfo;
    }

    // A share or patch rewrites the record and re-projects it, so the caller repairs this by repeating the request
    private static final String RETRY_REPAIRS = "its sharing record was updated, and repeating the request re-applies it";
    // Create and restore are not retried by a caller; the next write to the resource restores the field
    private static final String NEXT_WRITE_REPAIRS =
        "its sharing record was written, and the field is restored on the next update to the resource";
    // A create that finds the record already there changed only the field; a repeated migrate or the next update repairs it
    private static final String EXISTING_RECORD_REPAIRS =
        "its sharing record was unchanged, and repeating the request or the next update to the resource re-applies it";

    public final static Map<String, Object> INDEX_SETTINGS = Map.of("index.number_of_shards", 1, "index.hidden", "true");

    // Sharing record writes force no refresh: access checks read a record by realtime GET, so they see it at once. Only
    // the admin listing searches the sharing index, and it sees a record once that index is refreshed.
    private static final WriteRequest.RefreshPolicy RECORD_WRITE_REFRESH = WriteRequest.RefreshPolicy.NONE;
    // The all_shared_principals write forces a refresh, so search and list reflect a create, share, revoke or update as
    // soon as the request that made it returns.
    private static final WriteRequest.RefreshPolicy VISIBILITY_WRITE_REFRESH = WriteRequest.RefreshPolicy.IMMEDIATE;

    /**
     * Creates the sharing index with {@link #INDEX_SETTINGS} if it does not exist yet. The first sharing record written
     * for a resource index creates its sharing index, so a cluster has no sharing index until a resource needs one.
     * A snapshot restore can therefore bring back a sharing index without conflicting with an empty one.
     *
     * @param resourceSharingIndex the sharing index to create
     * @param listener             notified once the index exists, including when another node created it first
     */
    private void createSharingIndexIfAbsent(final String resourceSharingIndex, final ActionListener<Void> listener) {
        client.admin().indices().exists(new IndicesExistsRequest(resourceSharingIndex).local(true), ActionListener.wrap(response -> {
            if (response.isExists()) {
                listener.onResponse(null);
                return;
            }
            final CreateIndexRequest request = new CreateIndexRequest(resourceSharingIndex).settings(INDEX_SETTINGS).waitForActiveShards(1);
            client.admin().indices().create(request, ActionListener.wrap(created -> {
                LOGGER.info("Resource sharing index {} created.", resourceSharingIndex);
                listener.onResponse(null);
            }, e -> {
                if (ExceptionsHelper.unwrapCause(e) instanceof ResourceAlreadyExistsException) {
                    listener.onResponse(null);
                } else {
                    listener.onFailure(e);
                }
            }));
        }, listener::onFailure));
    }

    /**
     * @return true if the failure is the sharing index not existing yet, which means no resource of the resource index
     *         has a sharing record
     */
    private static boolean isIndexMissing(final Exception e) {
        // A multi-get item reports a missing index as a NoShardAvailableActionException caused by it
        return ExceptionsHelper.unwrap(e, IndexNotFoundException.class) != null;
    }

    public static String getSharingIndex(String resourceIndex) {
        return resourceIndex + "-sharing";
    }

    /**
     * Makes the sharing records of a resource index searchable now, for a bulk writer that answers once at the end.
     *
     * @param resourceIndex the resource index whose sharing index is refreshed; a missing sharing index is not an error
     */
    public void refreshSharingIndex(String resourceIndex) {
        String sharingIndex = getSharingIndex(resourceIndex);
        RefreshRequest refresh = new RefreshRequest(sharingIndex).indicesOptions(IndicesOptions.lenientExpandOpen());
        try (ThreadContext.StoredContext ignored = this.threadPool.getThreadContext().stashContext()) {
            RefreshResponse response = client.admin().indices().refresh(refresh).actionGet();
            if (response.getFailedShards() > 0) {
                LOGGER.warn(
                    "Refresh of {} failed on {} of {} shards: {}",
                    sharingIndex,
                    response.getFailedShards(),
                    response.getTotalShards(),
                    Arrays.toString(response.getShardFailures())
                );
            }
        }
    }

    /**
     * Sets a sharing record's {@code workspaces} to exactly the given set (adds and removals), keeping the write path
     * in step with the read path. Used by live associate/dissociate and by migration.
     * <p>
     * Monotonic: {@code sourceSeqNo} (the source-doc write's seq_no) is stored as {@code workspaces_seq_no} and a
     * reconcile applies only when it is newer, so a slow reconcile can't overwrite a newer one. Guarded by
     * if_seq_no/if_primary_term (retried on conflict); a not-yet-created record is retried. {@code created_by}/
     * {@code share_with} are untouched.
     *
     * @param workspaces  the exact workspace IDs the record should hold ({@code null}/empty clears membership)
     * @param sourceSeqNo the source-doc write's seq_no (monotonic guard)
     * @param listener    notified {@code true} if membership changed, else {@code false} (stale, in sync, or record
     *                    missing after retries)
     */
    public void reconcileWorkspaces(
        String resourceIndex,
        String resourceId,
        Set<String> workspaces,
        long sourceSeqNo,
        ActionListener<Boolean> listener
    ) {
        Set<String> target = workspaces == null ? Set.of() : new HashSet<>(workspaces);
        reconcileWorkspacesAttempt(getSharingIndex(resourceIndex), resourceId, target, sourceSeqNo, 1, listener);
    }

    private void reconcileWorkspacesAttempt(
        String resourceSharingIndex,
        String resourceId,
        Set<String> target,
        long sourceSeqNo,
        int attempt,
        ActionListener<Boolean> listener
    ) {
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            client.get(new GetRequest(resourceSharingIndex).id(resourceId), ActionListener.wrap(getResponse -> {
                ctx.restore();
                VersionedResourceSharing sharingRecord;
                try {
                    ResourceSharing record = parseSharingRecord(getResponse);
                    sharingRecord = record == null
                        ? null
                        : new VersionedResourceSharing(record, getResponse.getSeqNo(), getResponse.getPrimaryTerm());
                } catch (Exception e) {
                    listener.onFailure(e);
                    return;
                }
                reconcileFromRecord(resourceSharingIndex, resourceId, target, sourceSeqNo, attempt, sharingRecord, listener);
            }, e -> {
                ctx.restore();
                reconcileReadFailed(resourceSharingIndex, resourceId, target, sourceSeqNo, attempt, e, listener);
            }));
        }
    }

    /** Applies one reconcile attempt to a sharing record that has been read, or retries if there is none yet. */
    private void reconcileFromRecord(
        String resourceSharingIndex,
        String resourceId,
        Set<String> target,
        long sourceSeqNo,
        int attempt,
        VersionedResourceSharing sharingRecord,
        ActionListener<Boolean> listener
    ) {
        if (sharingRecord == null) {
            scheduleReconcileRetry(resourceSharingIndex, resourceId, target, sourceSeqNo, attempt, listener);
            return;
        }
        ResourceSharing record = sharingRecord.sharing();
        // Monotonic guard: an older source operation must never overwrite state written by a newer one.
        if (sourceSeqNo <= record.getWorkspacesSeqNo()) {
            listener.onResponse(false);
            return;
        }

        boolean contentChanged = !record.getWorkspaces().equals(target);
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            Map<String, Object> doc = new HashMap<>();
            doc.put("workspaces", new ArrayList<>(target));
            doc.put(WORKSPACES_SEQ_NO_FIELD, sourceSeqNo);
            UpdateRequest ur = client.prepareUpdate(resourceSharingIndex, resourceId)
                .setRefreshPolicy(RECORD_WRITE_REFRESH)
                .setDoc(doc)
                .setIfSeqNo(sharingRecord.seqNo())
                .setIfPrimaryTerm(sharingRecord.primaryTerm())
                .request();
            client.update(ur, ActionListener.wrap(updateResponse -> {
                ctx.restore();
                listener.onResponse(contentChanged);
            }, e -> {
                ctx.restore();
                // A concurrent reconcile won the compare-and-set; re-read and re-evaluate the guard.
                if (ExceptionsHelper.unwrapCause(e) instanceof VersionConflictEngineException
                    && attempt < WORKSPACE_RECONCILE_MAX_ATTEMPTS) {
                    reconcileWorkspacesAttempt(resourceSharingIndex, resourceId, target, sourceSeqNo, attempt + 1, listener);
                } else {
                    listener.onFailure(e);
                }
            }));
        }
    }

    private void reconcileReadFailed(
        String resourceSharingIndex,
        String resourceId,
        Set<String> target,
        long sourceSeqNo,
        int attempt,
        Exception e,
        ActionListener<Boolean> listener
    ) {
        if (isIndexMissing(e)) {
            // The sharing index is created with the first record, so it can be missing for the same reason
            scheduleReconcileRetry(resourceSharingIndex, resourceId, target, sourceSeqNo, attempt, listener);
        } else {
            listener.onFailure(e);
        }
    }

    /**
     * The record is created asynchronously; a reconcile from an immediate follow-up write can arrive first. Retry rather
     * than treating a missing record as synchronized.
     */
    private void scheduleReconcileRetry(
        String resourceSharingIndex,
        String resourceId,
        Set<String> target,
        long sourceSeqNo,
        int attempt,
        ActionListener<Boolean> listener
    ) {
        if (attempt < WORKSPACE_RECONCILE_MAX_ATTEMPTS) {
            threadPool.schedule(
                () -> reconcileWorkspacesAttempt(resourceSharingIndex, resourceId, target, sourceSeqNo, attempt + 1, listener),
                CONFLICT_RETRY_DELAY,
                ThreadPool.Names.GENERIC
            );
        } else {
            // Fail loud: the record never appeared, so the write-path record may be out of step with the
            // resource's workspaces. Re-run the migrate API to repair once the record exists.
            LOGGER.error(
                "Sharing record [{}] still missing after {} attempts; workspaces left unreconciled. Re-run "
                    + "POST _plugins/_security/api/resources/migrate to repair.",
                resourceId,
                attempt
            );
            listener.onResponse(false);
        }
    }

    /**
     * Brings the resource's {@code all_shared_principals} in step with its sharing record.
     * <p>
     * Each attempt reads the document version before the record and writes guarded by that version, so a write derived
     * from a newer record makes this one retry instead of landing last.
     *
     * @param resourceId    the resource to update
     * @param resourceIndex the index that holds the resource
     * @param version       resource document version to start from, or {@link ResourceVersion#UNKNOWN} to read it
     * @param listener      {@code true} once written, {@code false} if there is no sharing record
     */
    private void syncResourceVisibility(
        String resourceId,
        String resourceIndex,
        ResourceVersion version,
        ActionListener<Boolean> listener
    ) {
        syncResourceVisibilityAttempt(resourceId, resourceIndex, version, 1, listener);
    }

    /**
     * One sync attempt. A known version skips the version read.
     */
    private void syncResourceVisibilityAttempt(
        String resourceId,
        String resourceIndex,
        ResourceVersion version,
        int attempt,
        ActionListener<Boolean> listener
    ) {
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            if (version.isKnown()) {
                writeVisibilityFromRecord(resourceId, resourceIndex, version, attempt, ctx, listener);
                return;
            }
            ActionListener<Boolean> restoring = ActionListener.runBefore(listener, ctx::restore);
            GetRequest versionRead = new GetRequest(resourceIndex).id(resourceId)
                .fetchSourceContext(FetchSourceContext.DO_NOT_FETCH_SOURCE);
            client.get(versionRead, ActionListener.wrap(resource -> {
                if (!resource.isExists()) {
                    restoring.onFailure(resourceMissing(resourceId, resourceIndex));
                    return;
                }
                writeVisibilityFromRecord(
                    resourceId,
                    resourceIndex,
                    new ResourceVersion(resource.getSeqNo(), resource.getPrimaryTerm()),
                    attempt,
                    ctx,
                    listener
                );
            }, restoring::onFailure));
        }
    }

    /**
     * Reads the sharing record and writes the principals it allows, guarded by a document version read before the record.
     */
    private void writeVisibilityFromRecord(
        String resourceId,
        String resourceIndex,
        ResourceVersion version,
        int attempt,
        ThreadContext.StoredContext ctx,
        ActionListener<Boolean> listener
    ) {
        ActionListener<Boolean> restoring = ActionListener.runBefore(listener, ctx::restore);
        fetchSharingInfo(resourceIndex, resourceId, ActionListener.wrap(sharingInfo -> {
            if (sharingInfo == null) {
                restoring.onResponse(false);
                return;
            }
            writeVisibility(resourceId, resourceIndex, sharingInfo, version, attempt, ctx, listener);
        }, restoring::onFailure));
    }

    /**
     * Writes the field from a record just created, at the resource version its create produced, without reading either.
     * <p>
     * Only safe when that version was taken before the record was written. A later change to the record comes with a field
     * write that moves the version on, so this attempt conflicts and the retry reads both; if that field write was a NOOP,
     * this write lands, and the restore it triggers reads the record and writes the field again.
     */
    private void syncFromCreatedRecord(
        String resourceId,
        String resourceIndex,
        ResourceSharing createdRecord,
        ResourceVersion version,
        ActionListener<Boolean> listener
    ) {
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            writeVisibility(resourceId, resourceIndex, createdRecord, version, 1, ctx, listener);
        }
    }

    /**
     * Writes the principals {@code sharingInfo} allows, guarded by {@code version}; a conflict retries with fresh reads.
     */
    private void writeVisibility(
        String resourceId,
        String resourceIndex,
        ResourceSharing sharingInfo,
        ResourceVersion version,
        int attempt,
        ThreadContext.StoredContext ctx,
        ActionListener<Boolean> listener
    ) {
        ActionListener<Boolean> restoring = ActionListener.runBefore(listener, ctx::restore);
        UpdateRequest ur = client.prepareUpdate(resourceIndex, resourceId)
            .setRefreshPolicy(VISIBILITY_WRITE_REFRESH)
            .setDoc(Map.of(ALL_SHARED_PRINCIPALS_FIELD, sharingInfo.getAllPrincipals()))
            .setIfSeqNo(version.seqNo())
            .setIfPrimaryTerm(version.primaryTerm())
            .request();
        client.update(ur, ActionListener.wrap(updated -> restoring.onResponse(true), e -> {
            Throwable cause = ExceptionsHelper.unwrapCause(e);
            if (cause instanceof VersionConflictEngineException && attempt < SHARING_UPDATE_MAX_ATTEMPTS) {
                ctx.restore();
                retryVisibilitySync(resourceId, resourceIndex, attempt, listener);
                return;
            }
            if (cause instanceof DocumentMissingException) {
                restoring.onFailure(resourceMissing(resourceId, resourceIndex));
                return;
            }
            restoring.onFailure(e);
        }));
    }

    private void retryVisibilitySync(String resourceId, String resourceIndex, int attempt, ActionListener<Boolean> listener) {
        // Jittered, so two writers that lost the same race do not collide again on the next attempt
        long base = CONFLICT_RETRY_DELAY.millis();
        TimeValue delay = TimeValue.timeValueMillis(base + ThreadLocalRandom.current().nextLong(base));
        try {
            threadPool.schedule(new AbstractRunnable() {
                @Override
                protected void doRun() {
                    syncResourceVisibilityAttempt(resourceId, resourceIndex, ResourceVersion.UNKNOWN, attempt + 1, listener);
                }

                @Override
                public void onFailure(Exception e) {
                    listener.onFailure(e);
                }

                @Override
                public void onRejection(Exception e) {
                    listener.onFailure(e);
                }
            }, delay, ThreadPool.Names.GENERIC);
        } catch (Exception e) {
            listener.onFailure(e);
        }
    }

    /**
     * The failure reported when a sharing record was written but the resource's {@code all_shared_principals} was not.
     * The two live in separate indices and cannot be written atomically, so the record stands and the caller is told.
     */
    private static OpenSearchStatusException visibilityUpdateFailed(String resourceId, String outcome, Exception cause) {
        return new OpenSearchStatusException(
            "Failed to update which principals resource " + resourceId + " is visible to; " + outcome,
            RestStatus.INTERNAL_SERVER_ERROR,
            cause
        );
    }

    /** The failure to report for a failed sync: a missing resource as it is, anything else as a failed field write. */
    private static Exception visibilityFailure(String resourceId, String outcome, Exception cause) {
        return ExceptionsHelper.unwrapCause(cause) instanceof ResourceNotFoundException
            ? cause
            : visibilityUpdateFailed(resourceId, outcome, cause);
    }

    private static ResourceNotFoundException resourceMissing(String resourceId, String resourceIndex) {
        return new ResourceNotFoundException("Resource [{}] does not exist in [{}]", resourceId, resourceIndex);
    }

    /**
     * Restores {@code all_shared_principals} after a write to the resource document, which may have replaced it.
     * Starting from the version that write produced saves a read; a later write makes that attempt conflict, and the
     * retry reads the version again.
     *
     * @param resourceId    the resource that was written
     * @param resourceIndex the index that holds the resource
     * @param version       the version the write produced, or {@link ResourceVersion#UNKNOWN} to read it
     * @param listener      completes once the field matches the record, or immediately if there is no record
     */
    public void fetchAndUpdateResourceVisibility(
        String resourceId,
        String resourceIndex,
        ResourceVersion version,
        ActionListener<Void> listener
    ) {
        syncResourceVisibility(resourceId, resourceIndex, version, restoreListener(resourceId, resourceIndex, listener));
    }

    /**
     * A write to a resource document, with the values that its sharing record follows.
     *
     * @param resourceIndex      the index that holds the resource
     * @param resourceId         the resource that was written
     * @param version            the version the write produced
     * @param documentPrincipals the {@code all_shared_principals} the written document holds
     * @param workspaces         the workspaces the written document holds, or {@code null} to leave the record's alone
     * @param parentIdField      the document field that holds the parent id, or {@code null} for a type with no parent
     * @param parentType         the type of the parent
     * @param parentId           the parent id the written document holds
     */
    public record ResourceUpdate(String resourceIndex, String resourceId, ResourceVersion version, Set<String> documentPrincipals, Set<
        String> workspaces, String parentIdField, String parentType, String parentId) {
    }

    /**
     * Reads the sharing record once after a resource update. From that read it independently copies workspace
     * membership and the parent from the resource document into the record, and restores allowed principals from the
     * record onto the document. The principals are written only when the document does not already hold the ones the
     * record allows.
     *
     * @param update             the resource write
     * @param visibilityListener completes once the principals match the record, or at once if there is no record
     * @param workspacesListener as for {@link #reconcileWorkspaces}; not called when the update holds no workspaces
     * @param parentListener     as for {@link #reconcileParent}; not called for a type with no parent
     */
    public void syncAfterResourceUpdate(
        ResourceUpdate update,
        ActionListener<Void> visibilityListener,
        ActionListener<Boolean> workspacesListener,
        ActionListener<Boolean> parentListener
    ) {
        String resourceIndex = update.resourceIndex();
        String resourceId = update.resourceId();
        StepListener<VersionedResourceSharing> sharingRecordRead = new StepListener<>();

        if (update.parentIdField() != null) {
            ParentTarget target = new ParentTarget(
                resourceIndex,
                resourceId,
                update.parentIdField(),
                update.parentType(),
                update.parentId()
            );
            ActionListener<Boolean> parentCompletion = ActionListener.notifyOnce(parentListener);
            sharingRecordRead.whenComplete(
                sharingRecord -> reconcileParentFromRecord(target, 1, false, sharingRecord, parentCompletion),
                parentCompletion::onFailure
            );
        }

        // Copy workspace membership from the resource document into the sharing record.
        if (update.workspaces() != null) {
            ActionListener<Boolean> workspaceCompletion = ActionListener.notifyOnce(workspacesListener);
            sharingRecordRead.whenComplete(
                sharingRecord -> reconcileFromRecord(
                    getSharingIndex(resourceIndex),
                    resourceId,
                    update.workspaces(),
                    update.version().seqNo(),
                    1,
                    sharingRecord,
                    workspaceCompletion
                ),
                workspaceCompletion::onFailure
            );
        }

        // Restore allowed principals independently, even if workspace reconciliation fails.
        ActionListener<Boolean> visibilityCompletion = restoreListener(resourceId, resourceIndex, visibilityListener);
        sharingRecordRead.whenComplete(
            sharingRecord -> restorePrincipalsIfNeeded(
                resourceIndex,
                resourceId,
                update.version(),
                update.documentPrincipals(),
                sharingRecord,
                visibilityCompletion
            ),
            visibilityCompletion::onFailure
        );

        // Register both operations before starting the shared read, which restores the caller's context before notification.
        fetchSharingInfoWithVersion(resourceIndex, resourceId, sharingRecordRead);
    }

    /**
     * Sets a sharing record's {@code parent_id} to the parent that the resource document holds now.
     * Each write is guarded by the record's version and followed by a fresh read of the record and the document, so two
     * moves that race end on the newer document's parent.
     *
     * @param resourceIndex the index that holds the resource
     * @param resourceId    the resource that was written
     * @param parentIdField the document field that holds the parent id
     * @param parentType    the type of the parent, written with the parent id
     * @param parentId      the parent id the written document holds; an empty id is no parent
     * @param listener      {@code true} if the record's parent changed, else {@code false}
     */
    public void reconcileParent(
        String resourceIndex,
        String resourceId,
        String parentIdField,
        String parentType,
        String parentId,
        ActionListener<Boolean> listener
    ) {
        reconcileParentAttempt(
            new ParentTarget(resourceIndex, resourceId, parentIdField, parentType, parentId),
            1,
            false,
            ActionListener.notifyOnce(listener)
        );
    }

    /**
     * The parent that a resource document holds after a write.
     *
     * @param parentIdField the document field that holds the parent id
     * @param parentType    the type of the parent, written with the parent id
     * @param parentId      the parent id the written document holds; an empty id is no parent
     */
    private record ParentTarget(String resourceIndex, String resourceId, String parentIdField, String parentType, String parentId) {
        ParentTarget {
            parentId = StringUtils.defaultIfEmpty(parentId, null);
        }
    }

    private void reconcileParentAttempt(ParentTarget target, int attempt, boolean written, ActionListener<Boolean> listener) {
        fetchSharingInfoWithVersion(
            target.resourceIndex(),
            target.resourceId(),
            ActionListener.wrap(
                sharingRecord -> reconcileParentFromRecord(target, attempt, written, sharingRecord, listener),
                listener::onFailure
            )
        );
    }

    /**
     * Applies one parent reconcile attempt to a sharing record that has been read.
     * <p>
     * A reconcile that changes nothing cannot fail the version check of a slower write, so each write is re-checked by
     * another attempt.
     *
     * @param written whether this reconcile has written the record; such an attempt always reads the document
     */
    private void reconcileParentFromRecord(
        ParentTarget target,
        int attempt,
        boolean written,
        VersionedResourceSharing sharingRecord,
        ActionListener<Boolean> listener
    ) {
        if (sharingRecord == null) {
            scheduleParentReconcileRetry(target, attempt, written, listener);
            return;
        }
        String recordParentId = StringUtils.defaultIfEmpty(sharingRecord.sharing().getParentId(), null);
        // Most updates do not move the resource, so the common case costs no read beyond the shared record read
        if (!written && Objects.equals(recordParentId, target.parentId())) {
            listener.onResponse(false);
            return;
        }
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            ActionListener<Boolean> restoring = ActionListener.runBefore(listener, ctx::restore);
            GetRequest documentRead = new GetRequest(target.resourceIndex()).id(target.resourceId())
                .fetchSourceContext(new FetchSourceContext(true, new String[] { target.parentIdField() }, null));
            client.get(documentRead, ActionListener.wrap(document -> {
                if (!document.isExists()) {
                    restoring.onResponse(written);
                    return;
                }
                Object current = XContentMapValues.extractValue(target.parentIdField(), document.getSourceAsMap());
                String currentParentId = current == null ? null : StringUtils.defaultIfEmpty(current.toString(), null);
                if (Objects.equals(recordParentId, currentParentId)) {
                    restoring.onResponse(written);
                    return;
                }
                Map<String, Object> doc = new HashMap<>();
                // Written together, as migrate writes them: a parent check needs both, and a record with no parent has neither
                doc.put("parent_id", currentParentId);
                doc.put("parent_type", currentParentId == null ? null : target.parentType());
                UpdateRequest update = client.prepareUpdate(getSharingIndex(target.resourceIndex()), target.resourceId())
                    .setRefreshPolicy(RECORD_WRITE_REFRESH)
                    .setDoc(doc)
                    .setIfSeqNo(sharingRecord.seqNo())
                    .setIfPrimaryTerm(sharingRecord.primaryTerm())
                    .request();
                client.update(update, ActionListener.wrap(updated -> {
                    if (attempt < WORKSPACE_RECONCILE_MAX_ATTEMPTS) {
                        ctx.restore();
                        reconcileParentAttempt(target, attempt + 1, true, listener);
                    } else {
                        restoring.onResponse(true);
                    }
                }, e -> {
                    if (ExceptionsHelper.unwrapCause(e) instanceof VersionConflictEngineException
                        && attempt < WORKSPACE_RECONCILE_MAX_ATTEMPTS) {
                        ctx.restore();
                        reconcileParentAttempt(target, attempt + 1, written, listener);
                    } else {
                        restoring.onFailure(e);
                    }
                }));
            }, restoring::onFailure));
        }
    }

    private void scheduleParentReconcileRetry(ParentTarget target, int attempt, boolean written, ActionListener<Boolean> listener) {
        if (attempt < WORKSPACE_RECONCILE_MAX_ATTEMPTS) {
            try {
                threadPool.schedule(new AbstractRunnable() {
                    @Override
                    protected void doRun() {
                        reconcileParentAttempt(target, attempt + 1, written, listener);
                    }

                    @Override
                    public void onFailure(Exception e) {
                        listener.onFailure(e);
                    }

                    @Override
                    public void onRejection(Exception e) {
                        listener.onFailure(e);
                    }
                }, CONFLICT_RETRY_DELAY, ThreadPool.Names.GENERIC);
            } catch (Exception e) {
                listener.onFailure(e);
            }
        } else {
            LOGGER.warn(
                "Sharing record [{}] still missing after {} attempts; parent left unreconciled. Re-run "
                    + "POST _plugins/_security/api/resources/migrate to create it.",
                target.resourceId(),
                attempt
            );
            listener.onResponse(written);
        }
    }

    /** Restores the principals allowed by the sharing record only when the resource document's set differs. */
    private void restorePrincipalsIfNeeded(
        String resourceIndex,
        String resourceId,
        ResourceVersion resourceVersion,
        Set<String> documentPrincipals,
        VersionedResourceSharing sharingRecord,
        ActionListener<Boolean> listener
    ) {
        if (sharingRecord == null) {
            listener.onResponse(false);
            return;
        }

        ResourceSharing sharing = sharingRecord.sharing();
        Set<String> allowedPrincipals = new HashSet<>(sharing.getAllPrincipals());
        if (documentPrincipals.equals(allowedPrincipals)) {
            listener.onResponse(true);
            return;
        }

        try (ThreadContext.StoredContext ctx = threadPool.getThreadContext().stashContext()) {
            writeVisibility(resourceId, resourceIndex, sharing, resourceVersion, 1, ctx, listener);
        }
    }

    /** The sharing record a read returned, or {@code null} if there is none. */
    private static ResourceSharing parseSharingRecord(GetResponse getResponse) throws IOException {
        if (!getResponse.isExists()) {
            return null;
        }
        try (
            XContentParser parser = XContentType.JSON.xContent()
                .createParser(NamedXContentRegistry.EMPTY, LoggingDeprecationHandler.INSTANCE, getResponse.getSourceAsString())
        ) {
            parser.nextToken();
            ResourceSharing resourceSharing = ResourceSharing.fromXContent(parser);
            resourceSharing.setResourceId(getResponse.getId());
            return resourceSharing;
        }
    }

    private static ActionListener<Boolean> restoreListener(String resourceId, String resourceIndex, ActionListener<Void> listener) {
        return ActionListener.notifyOnce(ActionListener.wrap(written -> {
            if (!written) {
                LOGGER.debug("No sharing info found for resource {} in index {}", resourceId, resourceIndex);
            }
            listener.onResponse(null);
        }, e -> {
            LOGGER.error("Failed to restore principals field in [{}] for resource [{}]", resourceIndex, resourceId, e);
            listener.onFailure(visibilityFailure(resourceId, NEXT_WRITE_REPAIRS, e));
        }));
    }

    /**
     * Creates or updates a resource sharing record in the dedicated resource sharing index.
     * This method handles the persistence of sharing metadata for resources, including
     * the creator information and sharing permissions.
     *
     * @param resourceIndex The source index where the original resource is stored
     * @param sharingInfo   Object containing information about the user creating the resource and referential information
     *                      about the location of the resource and related docs
     *                      When provided, it should contain the access control settings for different groups:
     *                      {
     *                        "action-group": {
     *                          "users": ["user1", "user2"],
     *                          "roles": ["role1", "role2"],
     *                          "backend_roles": ["backend_role1"]
     *                        }
     *                      }
     * @param callerListener the record once created, {@code null} if one already existed (the field is then rewritten from it),
     *                       or the failure
     * @throws IOException if there are issues with index operations or JSON processing
     */
    public void indexResourceSharing(String resourceIndex, ResourceSharing sharingInfo, ActionListener<ResourceSharing> callerListener)
        throws IOException {
        indexResourceSharing(resourceIndex, sharingInfo, ResourceVersion.UNKNOWN, callerListener);
    }

    /**
     * Same as {@link #indexResourceSharing(String, ResourceSharing, ActionListener)}, but the field write starts from a
     * resource document version the caller already holds instead of reading it.
     *
     * @param resourceIndex  the index that holds the resource
     * @param sharingInfo    the record to create
     * @param version        the version the resource document's write produced, or {@link ResourceVersion#UNKNOWN} to read it
     * @param callerListener the record once created, {@code null} if one already existed (the field is then rewritten from it),
     *                       or the failure
     * @throws IOException if the record cannot be serialized
     */
    public void indexResourceSharing(
        String resourceIndex,
        ResourceSharing sharingInfo,
        ResourceVersion version,
        ActionListener<ResourceSharing> callerListener
    ) throws IOException {
        indexResourceSharing(resourceIndex, sharingInfo, version, false, callerListener);
    }

    /**
     * As {@link #indexResourceSharing(String, ResourceSharing, ResourceVersion, ActionListener)}, and marks the record
     * when {@code provisional} is set. The migrate API writes provisional records for a type that is not protected yet,
     * because nothing keeps such a record current; see {@link #replaceProvisionalRecord}.
     *
     * @param provisional whether to mark the record with {@value #PROVISIONAL_FIELD}
     */
    public void indexResourceSharing(
        String resourceIndex,
        ResourceSharing sharingInfo,
        ResourceVersion version,
        boolean provisional,
        ActionListener<ResourceSharing> callerListener
    ) throws IOException {
        final ActionListener<ResourceSharing> listener = ActionListener.notifyOnce(callerListener);
        String resourceId = sharingInfo.getResourceId();
        // TODO: Once stashContext is replaced with switchContext this call will have to be modified
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            IndexRequest ir = client.prepareIndex(resourceSharingIndex)
                .setRefreshPolicy(RECORD_WRITE_REFRESH)
                .setSource(recordSource(sharingInfo, provisional))
                .setOpType(DocWriteRequest.OpType.CREATE) // only create if an entry doesn't exist
                .setId(resourceId)
                .request();

            ActionListener<IndexResponse> irListener = ActionListener.wrap(idxResponse -> {
                ctx.restore();
                LOGGER.info("Successfully created {} entry for resource {} in index {}.", resourceSharingIndex, resourceId, resourceIndex);
                syncThenRespond(resourceIndex, sharingInfo, version, false, listener);
            }, (e) -> {
                if (ExceptionsHelper.unwrapCause(e) instanceof VersionConflictEngineException) {
                    // The record stands; rewrite the field from it, so a repeated create or migrate repairs a field that is out of step
                    LOGGER.debug("Entry for [{}] already exists in [{}], updating visibility from it", resourceId, resourceSharingIndex);
                    ctx.restore();
                    syncResourceVisibility(
                        resourceId,
                        resourceIndex,
                        version,
                        ActionListener.wrap(written -> listener.onResponse(null), syncError -> {
                            LOGGER.error(
                                "Failed to update principals field in [{}] for resource [{}]",
                                resourceIndex,
                                resourceId,
                                syncError
                            );
                            listener.onFailure(visibilityFailure(resourceId, EXISTING_RECORD_REPAIRS, syncError));
                        })
                    );
                } else {
                    LOGGER.error("Failed to create entry in [{}] for resource [{}]", resourceSharingIndex, resourceId, e);
                    listener.onFailure(e);
                }
            });
            // Writes the record once the sharing index exists
            createSharingIndexIfAbsent(resourceSharingIndex, ActionListener.wrap(unused -> client.index(ir, irListener), e -> {
                ctx.restore();
                LOGGER.error("Failed to create [{}] for resource [{}]", resourceSharingIndex, resourceId, e);
                listener.onFailure(e);
            }));
        }
    }

    /**
     * Marks a record that the migrate API wrote for a type that was not protected. The share, revoke and patch APIs
     * rewrite the whole record, which removes the mark, so a marked record holds only what migrate wrote.
     */
    public static final String PROVISIONAL_FIELD = "migrated_while_unprotected";

    private static Map<String, Object> recordSource(ResourceSharing sharingInfo, boolean provisional) throws IOException {
        Map<String, Object> source = XContentHelper.convertToMap(
            BytesReference.bytes(sharingInfo.toXContent(jsonBuilder(), ToXContent.EMPTY_PARAMS)),
            false,
            XContentType.JSON
        ).v2();
        if (provisional) {
            source.put(PROVISIONAL_FIELD, true);
        }
        return source;
    }

    /**
     * Rewrites a record that carries {@value #PROVISIONAL_FIELD} from {@code sharingInfo}, so that changes to the resource
     * since the last migrate call are in it, then brings the resource's principals in step. A record without the mark
     * is left as it is: it was created by the index listener, or changed through the share API.
     *
     * The record is replaced only while the resource document still has {@code documentVersion}, the version the
     * record was built from, so a change the index listener applied since then is never overwritten.
     *
     * @param documentVersion the version of the resource document that {@code sharingInfo} was built from
     * @param provisional     whether the new record keeps the mark, because the type is still not protected
     * @param listener        {@code true} if the record was rewritten, {@code false} if it has no mark, does not exist,
     *                        or the document changed since {@code documentVersion}
     */
    public void replaceProvisionalRecord(
        String resourceIndex,
        ResourceSharing sharingInfo,
        ResourceVersion documentVersion,
        boolean provisional,
        ActionListener<Boolean> listener
    ) {
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        String resourceId = sharingInfo.getResourceId();
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            client.get(new GetRequest(resourceSharingIndex).id(resourceId), ActionListener.wrap(record -> {
                if (!record.isExists()
                    || !Boolean.TRUE.equals(record.getSourceAsMap().get(PROVISIONAL_FIELD))
                    || !documentVersion.isKnown()) {
                    ctx.restore();
                    listener.onResponse(false);
                    return;
                }
                GetRequest documentRead = new GetRequest(resourceIndex).id(resourceId)
                    .fetchSourceContext(FetchSourceContext.DO_NOT_FETCH_SOURCE);
                client.get(documentRead, ActionListener.wrap(document -> {
                    if (!document.isExists() || document.getSeqNo() != documentVersion.seqNo()) {
                        // The document changed after migrate read it, so the record is replaced on the next run
                        ctx.restore();
                        listener.onResponse(false);
                        return;
                    }
                    Map<String, Object> source = recordSource(sharingInfo, provisional);
                    // The record now holds the document's workspaces at this version, so an older reconcile cannot apply
                    source.put(WORKSPACES_SEQ_NO_FIELD, documentVersion.seqNo());
                    IndexRequest ir = client.prepareIndex(resourceSharingIndex)
                        .setRefreshPolicy(RECORD_WRITE_REFRESH)
                        .setSource(source)
                        .setId(resourceId)
                        .setIfSeqNo(record.getSeqNo())
                        .setIfPrimaryTerm(record.getPrimaryTerm())
                        .request();
                    writeReplacement(ctx, ir, resourceIndex, resourceId, listener);
                }, e -> {
                    ctx.restore();
                    listener.onFailure(e);
                }));
            }, e -> {
                ctx.restore();
                if (isIndexMissing(e)) {
                    listener.onResponse(false);
                } else {
                    listener.onFailure(e);
                }
            }));
        }
    }

    /** Writes a replacement record, then brings the resource's principals in step with it. */
    private void writeReplacement(
        ThreadContext.StoredContext ctx,
        IndexRequest ir,
        String resourceIndex,
        String resourceId,
        ActionListener<Boolean> listener
    ) {
        client.index(ir, ActionListener.wrap(indexed -> {
            ctx.restore();
            syncResourceVisibility(resourceId, resourceIndex, ResourceVersion.UNKNOWN, ActionListener.wrap(written -> {
                if (written) {
                    listener.onResponse(true);
                } else {
                    listener.onFailure(visibilityUpdateFailed(resourceId, RETRY_REPAIRS, null));
                }
            }, listener::onFailure));
        }, e -> {
            ctx.restore();
            if (ExceptionsHelper.unwrapCause(e) instanceof VersionConflictEngineException) {
                // The record changed between the read and this write, so it is no longer migrate's to replace
                listener.onResponse(false);
            } else {
                listener.onFailure(e);
            }
        }));
    }

    /**
     * Deletes the records that carry {@value #PROVISIONAL_FIELD} and whose resource is not in {@code resourceIds}, so a
     * resource deleted since the last migrate call does not leave a record that a new resource with its id would take.
     *
     * @param resourceIds the ids of every resource document in {@code resourceIndex}
     * @return the ids of the deleted records; a record is kept when its resource exists again or the record changed since
     *         the scan
     */
    public List<String> deleteProvisionalRecordsNotIn(String resourceIndex, Set<String> resourceIds) throws IOException {
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        List<SearchHit> stale = new ArrayList<>();
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            SearchRequest search = new SearchRequest(resourceSharingIndex).allowPartialSearchResults(false)
                .scroll(TimeValue.timeValueMinutes(1L))
                .source(
                    new SearchSourceBuilder().query(QueryBuilders.termQuery(PROVISIONAL_FIELD, true))
                        .fetchSource(false)
                        .seqNoAndPrimaryTerm(true)
                        .size(1_000)
                );
            SearchResponse page;
            try {
                page = client.search(search).actionGet();
            } catch (Exception e) {
                if (isIndexMissing(e)) {
                    return List.of();
                }
                throw new IOException("Failed to read the provisional records of " + resourceIndex, e);
            }
            String scrollId = page.getScrollId();
            try {
                while (page.getHits().getHits().length > 0) {
                    if (page.getFailedShards() > 0) {
                        throw new IOException("Failed to read the provisional records of " + resourceIndex + ": shards failed");
                    }
                    for (SearchHit hit : page.getHits().getHits()) {
                        if (!resourceIds.contains(hit.getId())) {
                            stale.add(hit);
                        }
                    }
                    page = client.searchScroll(new SearchScrollRequest(scrollId).scroll(TimeValue.timeValueMinutes(1L))).actionGet();
                    scrollId = page.getScrollId();
                }
            } finally {
                ClearScrollRequest clear = new ClearScrollRequest();
                clear.addScrollId(scrollId);
                client.clearScroll(clear).actionGet();
            }
            List<String> deleted = new ArrayList<>();
            for (SearchHit hit : stale) {
                // A resource created with the id since the scan takes the record, so the record stays
                GetRequest documentRead = new GetRequest(resourceIndex).id(hit.getId())
                    .fetchSourceContext(FetchSourceContext.DO_NOT_FETCH_SOURCE);
                if (client.get(documentRead).actionGet().isExists()) {
                    continue;
                }
                DeleteRequest delete = new DeleteRequest(resourceSharingIndex, hit.getId()).setIfSeqNo(hit.getSeqNo())
                    .setIfPrimaryTerm(hit.getPrimaryTerm())
                    .setRefreshPolicy(RECORD_WRITE_REFRESH);
                try {
                    client.delete(delete).actionGet();
                    deleted.add(hit.getId());
                } catch (Exception e) {
                    // A write to the record since the scan, for example by another migrate call, keeps it
                    if (!(ExceptionsHelper.unwrapCause(e) instanceof VersionConflictEngineException)) {
                        throw e;
                    }
                }
            }
            return deleted;
        }
    }

    /**
     * Fetches all resource sharing records that match the specified system index. This method retrieves
     * a get of resource IDs associated with the given system index from the resource sharing index.
     *
     * <p>The method executes the following steps:
     * <ol>
     *   <li>Creates a search request with term query matching the system index</li>
     *   <li>Applies source filtering to only fetch resource_id field</li>
     *   <li>Executes the search with a limit of 10000 documents</li>
     *   <li>Processes the results to extract resource IDs</li>
     * </ol>
     *
     * <p>Example query structure:
     * <pre>
     * {
     *   "query": {
     *     "term": {
     *       "source_idx": "resource_index_name"
     *     }
     *   },
     *   "_source": ["resource_id"],
     *   "size": 10000
     * }
     * </pre>
     *
     * @param resourceIndex The source index to match against the source_idx field
     * @param listener    The listener to be notified when the operation completes.
     *                    The listener receives a set of resource IDs as a result.
     * @apiNote This method:
     * <ul>
     *   <li>Uses source filtering for optimal performance</li>
     *   <li>Performs exact matching on the source_idx field</li>
     *   <li>Returns an empty get instead of throwing exceptions</li>
     * </ul>
     */
    public void fetchAllResourceIds(String resourceIndex, ActionListener<Set<String>> listener) {
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        LOGGER.debug("Fetching all documents asynchronously from {}", resourceSharingIndex);
        Scroll scroll = new Scroll(TimeValue.timeValueMinutes(1L));

        try (ThreadContext.StoredContext ctx = threadPool.getThreadContext().stashContext()) {
            final SearchRequest searchRequest = new SearchRequest(resourceSharingIndex);
            searchRequest.scroll(scroll);

            MatchAllQueryBuilder query = QueryBuilders.matchAllQuery();

            executeSearchRequest(scroll, searchRequest, query, ActionListener.wrap(resourceIds -> {
                ctx.restore();
                LOGGER.debug("Found {} documents in {}", resourceIds.size(), resourceSharingIndex);
                listener.onResponse(resourceIds);
            }, exception -> {
                if (isIndexMissing(exception)) {
                    ctx.restore();
                    listener.onResponse(Collections.emptySet());
                    return;
                }
                LOGGER.error("Search failed while locating all records inside resourceIndex={} ", resourceIndex, exception);
                listener.onFailure(exception);
            }));
        }
    }

    /**
     * Fetches all resource-sharing records for a given resource-index
     * @param resourceIndex the index whose resource-sharing records are to be fetched
     * @param resourceType the resource type
     * @param listener to collect and return the sharing records
     */
    public void fetchAllResourceSharingRecords(String resourceIndex, String resourceType, ActionListener<Set<SharingRecord>> listener) {
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        LOGGER.debug("Fetching all resource-sharing records asynchronously from {}", resourceSharingIndex);
        Scroll scroll = new Scroll(TimeValue.timeValueMinutes(1L));

        try (ThreadContext.StoredContext ctx = threadPool.getThreadContext().stashContext()) {
            final SearchRequest searchRequest = new SearchRequest(resourceSharingIndex);
            searchRequest.scroll(scroll);

            MatchAllQueryBuilder query = QueryBuilders.matchAllQuery();

            executeAllSearchRequest(resourceIndex, resourceType, scroll, searchRequest, query, ActionListener.wrap(recs -> {
                ctx.restore();
                LOGGER.debug("Found {} resource-sharing records in {}", recs.size(), resourceSharingIndex);
                listener.onResponse(recs);
            }, exception -> {
                if (isIndexMissing(exception)) {
                    ctx.restore();
                    listener.onResponse(Collections.emptySet());
                    return;
                }
                LOGGER.error("Search failed while locating all records inside resourceIndex={} ", resourceIndex, exception);
                listener.onFailure(exception);
            }));
        }
    }

    /**
     * Helper method to fetch own and shared document IDs based on action-group match.
     * This method uses scroll API to handle large result sets efficiently.
     *
     * @param resourceIndex The source index to match against the source_idx field
     * @param entities      Set of values to match in the specified Recipient field. Used for logging. ActionGroupQuery is already updated with these values.
     * @param listener      The listener to be notified when the operation completes.
     *                      The listener receives a set of resource IDs as a result.
     * @throws RuntimeException if the search operation fails
     * @apiNote This method:
     * <ul>
     *   <li>Uses scroll API with 1-minute timeout</li>
     *   <li>Processes results in batches of 1000 documents</li>
     *   <li>Performs source filtering for optimization</li>
     *   <li>Uses nested queries for accessing array elements</li>
     *   <li>Properly cleans up scroll context after use</li>
     * </ul>
     */
    public void fetchAccessibleResourceIds(String resourceIndex, Set<String> entities, ActionListener<Set<String>> listener) {
        final Scroll scroll = new Scroll(TimeValue.timeValueMinutes(1L));

        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            // Search the RESOURCE INDEX directly (not the *-sharing index)
            SearchRequest searchRequest = new SearchRequest(resourceIndex);
            searchRequest.scroll(scroll);

            // We match any doc whose "principals" contains at least one of the entities
            // e.g., "user:alice", "role:admin", "backend:ops"
            BoolQueryBuilder boolQuery = QueryBuilders.boolQuery().filter(QueryBuilders.termsQuery(ALL_SHARED_PRINCIPALS_FIELD, entities));

            executeIdCollectingSearchRequest(scroll, searchRequest, boolQuery, ActionListener.wrap(resourceIds -> {
                ctx.restore();
                LOGGER.debug("Found {} accessible resources in {} for entities {}", resourceIds.size(), resourceIndex, entities);
                listener.onResponse(resourceIds);
            }, exception -> {
                if (exception instanceof IndexNotFoundException) {
                    LOGGER.debug("Index {} not found, returning empty set", resourceIndex, exception);
                    listener.onResponse(Collections.emptySet());
                    return;
                }
                LOGGER.error("Search failed for resourceIndex={}, entities={}", resourceIndex, entities, exception);
                listener.onFailure(exception);
            }));
        }
    }

    /**
     * Executes a search request against the resource index and collects _id values (resource IDs) using scroll.
     *
     * @param scroll        Search scroll context
     * @param searchRequest Initial search request
     * @param query         Query builder for the request
     * @param listener      Listener to receive the collected resource IDs
     */
    private void executeIdCollectingSearchRequest(
        Scroll scroll,
        SearchRequest searchRequest,
        AbstractQueryBuilder<? extends AbstractQueryBuilder<?>> query,
        ActionListener<Set<String>> listener
    ) {
        SearchSourceBuilder ssb = new SearchSourceBuilder().query(query).size(1000).fetchSource(false); // we only need _id

        searchRequest.source(ssb);

        StepListener<SearchResponse> searchStep = new StepListener<>();
        client.search(searchRequest, searchStep);

        searchStep.whenComplete(initialResponse -> {
            Set<String> collectedResourceIds = new HashSet<>();
            String scrollId = initialResponse.getScrollId();
            processScrollIds(collectedResourceIds, scroll, scrollId, initialResponse.getHits().getHits(), listener);
        }, listener::onFailure);
    }

    /**
     * Recursively processes scroll results and collects hit IDs.
     *
     * @param collectedResourceIds Internal accumulator for resource IDs
     * @param scroll               Scroll context
     * @param scrollId             Scroll ID
     * @param hits                 Search hits
     * @param listener             Listener to receive final set of resource IDs
     */
    private void processScrollIds(
        Set<String> collectedResourceIds,
        Scroll scroll,
        String scrollId,
        SearchHit[] hits,
        ActionListener<Set<String>> listener
    ) {
        if (hits == null || hits.length == 0) {
            clearScroll(scrollId, ActionListener.wrap(ignored -> listener.onResponse(collectedResourceIds), listener::onFailure));
            return;
        }

        for (SearchHit hit : hits) {
            // Resource ID is the document _id in the resource index
            collectedResourceIds.add(hit.getId());
        }

        SearchScrollRequest scrollRequest = new SearchScrollRequest(scrollId).scroll(scroll);
        client.searchScroll(
            scrollRequest,
            ActionListener.wrap(
                scrollResponse -> processScrollIds(
                    collectedResourceIds,
                    scroll,
                    scrollResponse.getScrollId(),
                    scrollResponse.getHits().getHits(),
                    listener
                ),
                e -> clearScroll(scrollId, ActionListener.wrap(ignored -> listener.onFailure(e), ex -> {
                    e.addSuppressed(ex);
                    listener.onFailure(e);
                }))
            )
        );
    }

    /**
     * Fetches a specific resource sharing document by its resource ID and system resourceIndex.
     * This method performs an exact match search and parses the result into a ResourceSharing object.
     *
     * <p>The method executes the following steps:
     * <ol>
     *   <li>Validates input parameters for null/empty values</li>
     *   <li>Creates a search request with a bool query for exact matching</li>
     *   <li>Executes the search with a limit of 1 document</li>
     *   <li>Parses the result using XContent parser if found</li>
     *   <li>Returns null if no matching document exists</li>
     * </ol>
     *
     * <p>Example query structure:
     * <pre>
     * {
     *   "query": {
     *     "bool": {
     *       "must": [
     *         { "term": { "source_idx": "resource_index_name" } },
     *         { "term": { "resource_id": "resource_id_value" } }
     *       ]
     *     }
     *   },
     *   "size": 1
     * }
     * </pre>
     *
     * @param resourceIndex       The source resourceIndex to match against the source_idx field
     * @param resourceId  The resource ID to fetch. Must exactly match the resource_id field
     * @param listener    The listener to be notified when the operation completes.
     *                    The listener receives the parsed ResourceSharing object or null if not found
     * @throws IllegalArgumentException if resourceIndex or resourceId is null or empty
     * @throws RuntimeException         if the search operation fails or parsing errors occur,
     *                                  wrapping the underlying exception
     * @apiNote This method:
     * <ul>
     *   <li>Uses term queries for exact matching</li>
     *   <li>Expects only one matching document per resource ID</li>
     *   <li>Uses XContent parsing for consistent object creation</li>
     *   <li>Returns null instead of throwing exceptions for non-existent documents</li>
     *   <li>Provides detailed logging for troubleshooting</li>
     * </ul>
     * <p>
     * Example usage:
     * <pre>
     * ResourceSharing sharing = fetchDocumentById("myIndex", "resource123");
     * if (sharing != null) {
     *     // Process the resource sharing object
     * }
     * </pre>
     */
    /**
     * Fetches multiple resource-sharing records from the sharing index for {@code resourceIndex} in a single
     * {@link MultiGetRequest} round-trip, rather than one {@link #fetchSharingInfo} GET per id.
     * <p>
     * This is used on the authorization path when a resource inherits access from a set of container resources
     * (e.g. the workspaces it belongs to): all containers live in the same sharing index with known ids, so a single
     * mget avoids an N+1 sequential-GET pattern on the privilege hot path.
     * <p>
     * Records that do not exist or fail to parse are simply omitted from the result map; the operation only fails if the
     * mget itself fails.
     *
     * @param resourceIndex the source resource index whose sharing index should be queried
     * @param resourceIds   the ids of the sharing records to fetch
     * @param listener      notified with a map of {@code resourceId -> ResourceSharing} for the records that exist
     */
    public void fetchSharingInfoForIds(
        String resourceIndex,
        Collection<String> resourceIds,
        ActionListener<Map<String, ResourceSharing>> listener
    ) {
        fetchSharingInfoForIds(resourceIndex, resourceIds, false, listener);
    }

    /**
     * Fetches the resource-sharing records for {@code resourceIds} in one multi-get, like
     * {@link #fetchSharingInfoForIds(String, Collection, ActionListener)}, but fails when a record cannot be read. A
     * record that does not exist, or a sharing index that does not exist, is absent from the result.
     *
     * @param resourceIndex the source resource index whose sharing index should be queried
     * @param resourceIds   the ids of the sharing records to fetch
     * @param listener      notified with the records that exist, or with the first read or parse failure
     */
    public void fetchExistingSharingInfoForIds(
        String resourceIndex,
        Collection<String> resourceIds,
        ActionListener<Map<String, ResourceSharing>> listener
    ) {
        fetchSharingInfoForIds(resourceIndex, resourceIds, true, listener);
    }

    private void fetchSharingInfoForIds(
        String resourceIndex,
        Collection<String> resourceIds,
        boolean failOnUnreadable,
        ActionListener<Map<String, ResourceSharing>> listener
    ) {
        if (StringUtils.isBlank(resourceIndex) || resourceIds == null || resourceIds.isEmpty()) {
            listener.onResponse(Collections.emptyMap());
            return;
        }
        String resourceSharingIndex = getSharingIndex(resourceIndex);

        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            final MultiGetRequest mget = new MultiGetRequest();
            for (String id : resourceIds) {
                mget.add(new MultiGetRequest.Item(resourceSharingIndex, id));
            }

            client.multiGet(mget, ActionListener.wrap(mres -> {
                ctx.restore();
                Map<String, ResourceSharing> records = new HashMap<>();
                for (MultiGetItemResponse item : mres.getResponses()) {
                    if (item == null) continue;
                    if (item.isFailed()) {
                        if (failOnUnreadable && !isIndexMissing(item.getFailure().getFailure())) {
                            listener.onFailure(item.getFailure().getFailure());
                            return;
                        }
                        continue;
                    }
                    final GetResponse gr = item.getResponse();
                    if (gr == null || !gr.isExists()) continue;
                    try {
                        records.put(gr.getId(), parseSharingRecord(gr));
                    } catch (Exception ex) {
                        if (failOnUnreadable) {
                            listener.onFailure(ex);
                            return;
                        }
                        LOGGER.warn("Failed to parse resource-sharing doc id={} from {}", gr.getId(), resourceSharingIndex, ex);
                    }
                }
                listener.onResponse(records);
            }, exception -> {
                ctx.restore();
                String failureResponse = "Something went wrong while batch-fetching resource sharing records from " + resourceSharingIndex;
                LOGGER.error(failureResponse, exception);
                listener.onFailure(new OpenSearchStatusException(failureResponse, RestStatus.INTERNAL_SERVER_ERROR, exception));
            }));
        }
    }

    public void fetchSharingInfo(String resourceIndex, String resourceId, ActionListener<ResourceSharing> listener) {
        if (StringUtils.isBlank(resourceIndex) || StringUtils.isBlank(resourceId)) {
            listener.onFailure(new IllegalArgumentException("resourceIndex and resourceId must not be null or empty"));
            return;
        }
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        LOGGER.debug("Fetching document from {}, matching resource_id: {}", resourceSharingIndex, resourceId);

        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {

            GetRequest getRequest = new GetRequest(resourceSharingIndex).id(resourceId);

            client.get(getRequest, ActionListener.wrap(getResponse -> {
                ctx.restore();
                try {
                    if (!getResponse.isExists()) {
                        LOGGER.debug(
                            "No document found in {} matching resource_id: {} and source_idx {}",
                            resourceSharingIndex,
                            resourceId,
                            resourceIndex
                        );
                        listener.onResponse(null);
                        return;
                    }
                    ResourceSharing resourceSharing = parseSharingRecord(getResponse);
                    LOGGER.debug(
                        "Successfully fetched document from {} matching resource_id: {} and source_idx: {}",
                        resourceSharingIndex,
                        resourceId,
                        resourceIndex
                    );
                    listener.onResponse(resourceSharing);
                } catch (Exception e) {
                    String failureResponse = "Failed to parse document matching resource_id: "
                        + resourceId
                        + " and source_idx: "
                        + resourceIndex
                        + " from "
                        + resourceSharingIndex;
                    LOGGER.error(failureResponse, e);
                    listener.onFailure(new OpenSearchStatusException(failureResponse, RestStatus.INTERNAL_SERVER_ERROR, e));
                }
            }, exception -> {
                if (isIndexMissing(exception)) {
                    ctx.restore();
                    LOGGER.debug("{} does not exist, so resource_id: {} has no sharing record", resourceSharingIndex, resourceId);
                    listener.onResponse(null);
                    return;
                }
                String failureResponse = "Something went wrong while fetching resource sharing record for resource_id: "
                    + resourceId
                    + " and source_idx: "
                    + resourceIndex
                    + " from "
                    + resourceSharingIndex;
                LOGGER.error(failureResponse, exception);
                listener.onFailure(new OpenSearchStatusException(failureResponse, RestStatus.INTERNAL_SERVER_ERROR));
            }));

        }
    }

    /**
     * Updates the sharing configuration for an existing resource in the resource sharing index.
     * NOTE: This method only grants new access. To update/remove access use {@link #patchSharingInfo(String, String, ShareWith, ShareWith, ActionListener)}
     * This method modifies the sharing permissions for a specific resource identified by its
     * resource ID and source index.
     *
     * @param resourceId      The unique identifier of the resource whose sharing configuration needs to be updated
     * @param resourceIndex   The source index where the original resource is stored
     * @param shareWith       Updated sharing configuration object containing access control settings:
     *                        {
     *                        "action-group": {
     *                        "users": ["user1", "user2"],
     *                        "roles": ["role1", "role2"],
     *                        "backend_roles": ["backend_role1"]
     *                        }
     *                        }
     * @param listener        Listener to be notified when the operation completes
     * @throws RuntimeException if there's an error during the update operation
     */
    public void share(String resourceId, String resourceIndex, ShareWith shareWith, ActionListener<ResourceSharing> listener) {
        shareAttempt(resourceId, resourceIndex, shareWith, 1, ActionListener.notifyOnce(listener));
    }

    private void shareAttempt(
        String resourceId,
        String resourceIndex,
        ShareWith shareWith,
        int attempt,
        ActionListener<ResourceSharing> listener
    ) {
        // Re-fetch on each attempt so a version conflict re-applies the mutation to the LATEST record (picking up any
        // concurrent workspace reconcile) rather than reverting to a stale snapshot.
        fetchSharingInfoWithVersion(resourceIndex, resourceId, ActionListener.wrap(versioned -> {
            if (versioned == null) {
                LOGGER.debug("No sharing record found for resource {}", resourceId);
                listener.onResponse(null);
                return;
            }
            ResourceSharing sharingInfo = versioned.sharing();
            for (String accessLevel : shareWith.accessLevels()) {
                sharingInfo.share(accessLevel, shareWith.atAccessLevel(accessLevel));
            }
            if (shareWith.getGeneralAccess() != null) {
                sharingInfo.setGeneralAccess(shareWith.getGeneralAccess());
            }
            indexSharingRecordWithCas(
                resourceIndex,
                sharingInfo,
                versioned.seqNo(),
                versioned.primaryTerm(),
                () -> shareAttempt(resourceId, resourceIndex, shareWith, attempt + 1, listener),
                attempt,
                listener
            );
        }, listener::onFailure));
    }

    /**
     * Writes a whole sharing record guarded by its version, then brings {@code all_shared_principals} in step with it.
     * <p>
     * On a version conflict it runs {@code onConflictRetry}, which re-fetches and re-applies the mutation, so a concurrent
     * workspace reconcile is never overwritten.
     */
    private void indexSharingRecordWithCas(
        String resourceIndex,
        ResourceSharing sharingInfo,
        long seqNo,
        long primaryTerm,
        Runnable onConflictRetry,
        int attempt,
        ActionListener<ResourceSharing> listener
    ) throws IOException {
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        String resourceId = sharingInfo.getResourceId();
        try (ThreadContext.StoredContext ctx = threadPool.getThreadContext().stashContext()) {
            IndexRequest ir = client.prepareIndex(resourceSharingIndex)
                .setId(resourceId)
                .setRefreshPolicy(RECORD_WRITE_REFRESH)
                .setSource(sharingInfo.toXContent(jsonBuilder(), ToXContent.EMPTY_PARAMS))
                .setOpType(DocWriteRequest.OpType.INDEX)
                .setIfSeqNo(seqNo)
                .setIfPrimaryTerm(primaryTerm)
                .request();

            client.index(ir, ActionListener.wrap(idxResponse -> {
                ctx.restore();
                LOGGER.info("Successfully updated {} entry for resource {} in index {}.", resourceSharingIndex, resourceId, resourceIndex);
                syncThenRespond(resourceIndex, sharingInfo, ResourceVersion.UNKNOWN, true, listener);
            }, e -> {
                ctx.restore();
                // A concurrent write (e.g. a workspace reconcile) changed the record; re-fetch and re-apply.
                if (ExceptionsHelper.unwrapCause(e) instanceof VersionConflictEngineException && attempt < SHARING_UPDATE_MAX_ATTEMPTS) {
                    onConflictRetry.run();
                } else {
                    LOGGER.error("Failed to update the sharing record for resource [{}]", resourceId, e);
                    listener.onFailure(e);
                }
            }));
        }
    }

    /**
     * Like {@link #fetchSharingInfo} but also captures the document's {@code _seq_no}/{@code _primary_term} for a
     * subsequent optimistic-concurrency write. Responds with {@code null} when no record exists.
     */
    private void fetchSharingInfoWithVersion(String resourceIndex, String resourceId, ActionListener<VersionedResourceSharing> listener) {
        if (StringUtils.isBlank(resourceIndex) || StringUtils.isBlank(resourceId)) {
            listener.onFailure(new IllegalArgumentException("resourceIndex and resourceId must not be null or empty"));
            return;
        }
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            client.get(new GetRequest(resourceSharingIndex).id(resourceId), ActionListener.wrap(getResponse -> {
                ctx.restore();
                if (!getResponse.isExists()) {
                    listener.onResponse(null);
                    return;
                }
                try {
                    ResourceSharing resourceSharing = parseSharingRecord(getResponse);
                    listener.onResponse(
                        new VersionedResourceSharing(resourceSharing, getResponse.getSeqNo(), getResponse.getPrimaryTerm())
                    );
                } catch (Exception e) {
                    String failure = "Failed to parse sharing record " + resourceId;
                    LOGGER.error(failure, e);
                    listener.onFailure(new OpenSearchStatusException(failure, RestStatus.INTERNAL_SERVER_ERROR, e));
                }
            }, e -> {
                ctx.restore();
                if (isIndexMissing(e)) {
                    listener.onResponse(null);
                    return;
                }
                listener.onFailure(e);
            }));
        }
    }

    /** A parsed sharing record together with the document version fields needed for an optimistic-concurrency write. */
    private record VersionedResourceSharing(ResourceSharing sharing, long seqNo, long primaryTerm) {
    }

    /**
     * Fetch existing share_with, apply the patch ops in-memory, and update the sharing record.
     * Two ops are supported:
     * 1. share_with -> upgrade or downgrade access; share with new entities
     * 2. revoke -> revoke access for existing entities
     * @param resourceId    id of the resource to apply the patch to
     * @param resourceIndex name of the index where resource is present
     * @param add  the recipients to be shared with
     * @param revoke  the recipients to be revoked with
     * @param listener      listener to be notified in case of success or failure
     */
    public void patchSharingInfo(
        String resourceId,
        String resourceIndex,
        ShareWith add,
        ShareWith revoke,
        boolean generalAccessPresent,
        String generalAccess,
        ActionListener<ResourceSharing> listener
    ) {
        patchAttempt(resourceId, resourceIndex, add, revoke, generalAccessPresent, generalAccess, 1, ActionListener.notifyOnce(listener));
    }

    private void patchAttempt(
        String resourceId,
        String resourceIndex,
        ShareWith add,
        ShareWith revoke,
        boolean generalAccessPresent,
        String generalAccess,
        int attempt,
        ActionListener<ResourceSharing> listener
    ) {
        // Re-fetch on each attempt so a version conflict re-applies the patch to the LATEST record (picking up any
        // concurrent workspace reconcile) rather than reverting to a stale snapshot.
        fetchSharingInfoWithVersion(resourceIndex, resourceId, ActionListener.wrap(versioned -> {
            if (versioned == null) {
                LOGGER.debug("No sharing record found for resource {}", resourceId);
                listener.onResponse(null);
                return;
            }
            ResourceSharing sharingInfo = versioned.sharing();
            if (add != null) {
                sharingInfo.applyAdd(add);
            }
            if (revoke != null) {
                sharingInfo.applyRevoke(revoke);
            }
            if (generalAccessPresent) {
                sharingInfo.setGeneralAccess(generalAccess);
            }
            indexSharingRecordWithCas(
                resourceIndex,
                sharingInfo,
                versioned.seqNo(),
                versioned.primaryTerm(),
                () -> patchAttempt(resourceId, resourceIndex, add, revoke, generalAccessPresent, generalAccess, attempt + 1, listener),
                attempt,
                listener
            );
        }, listener::onFailure));
    }

    /**
     * Deletes resource sharing records that match the specified source index and resource ID.
     * This method performs a delete-by-query operation in the resource sharing index.
     *
     * <p>The method executes the following steps:
     * <ol>
     *   <li>Creates a delete-by-query request with a bool query</li>
     *   <li>Matches documents based on exact source index and resource ID</li>
     *   <li>Executes the delete operation with immediate refresh</li>
     *   <li>Returns the success/failure status based on deletion results</li>
     * </ol>
     *
     * <p>Example document structure that will be deleted:
     * <pre>
     * {
     *   "source_idx": "source_index_name",
     *   "resource_id": "resource_id_value",
     *   "share_with": {
     *     // sharing configuration
     *   }
     * }
     * </pre>
     *
     * @param resourceIndex  The source index to match in the query (exact match)
     * @param resourceId The resource ID to match in the query (exact match)
     * @param listener   The listener to be notified when the operation completes
     * @throws IllegalArgumentException if resourceIndex or resourceId is null/empty
     * @throws RuntimeException         if the delete operation fails or encounters an error
     * @implNote The delete operation uses a bool query with two must clauses to ensure exact matching:
     * <pre>
     * {
     *   "query": {
     *     "bool": {
     *       "must": [
     *         { "term": { "source_idx": resourceIndex } },
     *         { "term": { "resource_id": resourceId } }
     *       ]
     *     }
     *   }
     * }
     * </pre>
     */
    public void deleteResourceSharingRecord(String resourceId, String resourceIndex, ActionListener<Boolean> listener) {
        String resourceSharingIndex = getSharingIndex(resourceIndex);
        LOGGER.debug(
            "Deleting documents asynchronously from {} where source_idx = {} and resource_id = {}",
            resourceSharingIndex,
            resourceIndex,
            resourceId
        );

        // Delete it as super-admin. This method is only called in postDelete handler for resource-index
        try (ThreadContext.StoredContext ctx = this.threadPool.getThreadContext().stashContext()) {
            DeleteRequest deleteRequest = new DeleteRequest(resourceSharingIndex, resourceId);

            client.delete(deleteRequest, ActionListener.wrap(deleteResponse -> {
                ctx.restore();
                boolean deleted = DocWriteResponse.Result.DELETED.equals(deleteResponse.getResult());
                if (deleted) {
                    LOGGER.debug("Successfully deleted {} documents from {}", deleted, resourceSharingIndex);
                    listener.onResponse(true);
                } else {
                    LOGGER.debug(
                        "No documents found to delete in {} for source_idx: {} and resource_id: {}",
                        resourceSharingIndex,
                        resourceIndex,
                        resourceId
                    );
                    // No documents were deleted
                    listener.onResponse(false);
                }
            }, failResponse -> {
                if (isIndexMissing(failResponse)) {
                    ctx.restore();
                    LOGGER.debug("{} does not exist, so resource_id: {} has no record to delete", resourceSharingIndex, resourceId);
                    listener.onResponse(false);
                    return;
                }
                LOGGER.error("Failed to delete documents from {}", resourceSharingIndex, failResponse);
                listener.onFailure(failResponse);
            }));

        }
    }

    /**
     * Executes a search request and returns a set of collected resource IDs using scroll.
     *
     * @param scroll        Search scroll context
     * @param searchRequest Initial search request
     * @param query         Query builder for the request
     * @param listener      Listener to receive the collected resource IDs
     */
    private void executeSearchRequest(
        Scroll scroll,
        SearchRequest searchRequest,
        AbstractQueryBuilder<? extends AbstractQueryBuilder<?>> query,
        ActionListener<Set<String>> listener
    ) {
        SearchSourceBuilder searchSourceBuilder = new SearchSourceBuilder().query(query)
            .size(1000)
            .fetchSource(new String[] { "resource_id" }, null);

        searchRequest.source(searchSourceBuilder);

        StepListener<SearchResponse> searchStep = new StepListener<>();
        client.search(searchRequest, searchStep);

        searchStep.whenComplete(initialResponse -> {
            Set<String> collectedResourceIds = new HashSet<>();
            String scrollId = initialResponse.getScrollId();
            processScrollResultsAndCollectResourceIds(
                collectedResourceIds,
                scroll,
                scrollId,
                initialResponse.getHits().getHits(),
                listener
            );
        }, listener::onFailure);
    }

    /**
     * Executes a search request and returns a set of collected resource-sharing documents using scroll.
     * @param resourceIndex the index whose records are to be searched
     * @param resourceType  the resource type
     * @param scroll        Search scroll context
     * @param searchRequest Initial search request
     * @param query         Query builder for the request
     * @param listener      Listener to receive the collected resource sharing records
     */
    private void executeAllSearchRequest(
        String resourceIndex,
        String resourceType,
        Scroll scroll,
        SearchRequest searchRequest,
        AbstractQueryBuilder<? extends AbstractQueryBuilder<?>> query,
        ActionListener<Set<SharingRecord>> listener
    ) {
        SearchSourceBuilder searchSourceBuilder = new SearchSourceBuilder().query(query)
            .size(1000)
            .fetchSource(new String[] { "resource_id", "tenant", "created_by", "share_with" }, null);

        searchRequest.source(searchSourceBuilder);

        StepListener<SearchResponse> searchStep = new StepListener<>();
        client.search(searchRequest, searchStep);

        searchStep.whenComplete(initialResponse -> {
            Set<SharingRecord> recs = new HashSet<>();
            String scrollId = initialResponse.getScrollId();
            processScrollResultsAndCollectSharingRecords(
                null,
                true,
                resourceIndex,
                resourceType,
                recs,
                scroll,
                scrollId,
                initialResponse.getHits().getHits(),
                listener
            );
        }, listener::onFailure);
    }

    /**
     * Fetches resource-sharing records for this user for a given resource-index.
     * Executes in 2 steps:
     * Step-1:
     *  - Fetch resource-ids from the resource index
     * Step-2:
     *  - Use mget in batches of 1000 to get the resource sharing records.
     *
     * @param resourceIndex the index for which records are to be searched
     * @param resourceIndex the resource type
     * @param user the user that is requesting the records
     * @param flatPrincipals user's name, roles, backend_roles to be used for matching.
     * @param listener to collect and return accessible sharing records
     */
    public void fetchAccessibleResourceSharingRecords(
        String resourceIndex,
        String resourceType,
        User user,
        Set<String> flatPrincipals,
        ActionListener<Set<SharingRecord>> listener
    ) {
        final String resourceSharingIndex = getSharingIndex(resourceIndex);
        final ThreadContext.StoredContext stored = this.threadPool.getThreadContext().stashContext();

        // Phase 1: resolve resource IDs from the RESOURCE index
        fetchAccessibleResourceIds(resourceIndex, flatPrincipals, ActionListener.wrap(ids -> {
            if (ids == null || ids.isEmpty()) {
                stored.restore();
                listener.onResponse(Collections.emptySet());
                return;
            }

            final List<String> idList = new ArrayList<>(ids);
            final int BATCH = 1000; // tune if docs are large
            final Set<SharingRecord> out = ConcurrentHashMap.newKeySet();
            final AtomicInteger cursor = new AtomicInteger(0);
            final String[] includes = { "resource_id", "tenant", "created_by", "share_with" };

            // self-referencing lambda for batch run
            final AtomicReference<Runnable> submitNextRef = new AtomicReference<>();

            // Phase 2: mGet resource sharing records in a batch
            submitNextRef.set(() -> {
                int start = cursor.getAndAdd(BATCH); // offset
                if (start >= idList.size()) {
                    stored.restore();
                    listener.onResponse(out);

                    return;
                }
                int end = Math.min(start + BATCH, idList.size());

                final MultiGetRequest mget = new MultiGetRequest();
                final FetchSourceContext fsc = new FetchSourceContext(true, includes, Strings.EMPTY_ARRAY);
                for (int i = start; i < end; i++) {
                    mget.add(new MultiGetRequest.Item(resourceSharingIndex, idList.get(i)).fetchSourceContext(fsc));
                }

                client.multiGet(mget, ActionListener.wrap(mres -> {
                    for (MultiGetItemResponse item : mres.getResponses()) {
                        if (item == null || item.isFailed()) continue;
                        final GetResponse gr = item.getResponse();
                        if (gr == null || !gr.isExists()) continue;

                        try (
                            XContentParser p = XContentHelper.createParser(
                                NamedXContentRegistry.EMPTY,
                                THROW_UNSUPPORTED_OPERATION,
                                gr.getSourceAsBytesRef(),
                                XContentType.JSON
                            )
                        ) {
                            p.nextToken();
                            ResourceSharing rs = ResourceSharing.fromXContent(p);
                            boolean canShare = canUserShare(user, /* isAdmin */ false, rs, resourceType);
                            out.add(new SharingRecord(rs, canShare));
                        } catch (Exception ex) {
                            LOGGER.warn("Failed to parse resource-sharing doc id={}", gr.getId(), ex);
                        }
                    }
                    // next batch
                    submitNextRef.get().run();
                }, e -> {
                    try {
                        listener.onFailure(e);
                    } finally {
                        stored.restore();
                    }
                }));
            });

            // kick off
            submitNextRef.get().run();

        }, e -> {
            stored.restore();
            listener.onFailure(e);
        }));
    }

    /**
     * Recursively processes scroll results and collects resource IDs.
     *
     * @param collectedResourceIds Internal accumulator for resource IDs
     * @param scroll               Scroll context
     * @param scrollId             Scroll ID
     * @param hits                 Search hits
     * @param listener             Listener to receive final set of resource IDs
     */
    private void processScrollResultsAndCollectResourceIds(
        Set<String> collectedResourceIds,
        Scroll scroll,
        String scrollId,
        SearchHit[] hits,
        ActionListener<Set<String>> listener
    ) {
        if (hits == null || hits.length == 0) {
            clearScroll(scrollId, ActionListener.wrap(ignored -> listener.onResponse(collectedResourceIds), listener::onFailure));
            return;
        }

        for (SearchHit hit : hits) {
            Map<String, Object> source = hit.getSourceAsMap();
            if (source != null && source.containsKey("resource_id")) {
                collectedResourceIds.add(source.get("resource_id").toString());
            }
        }

        SearchScrollRequest scrollRequest = new SearchScrollRequest(scrollId).scroll(scroll);
        client.searchScroll(
            scrollRequest,
            ActionListener.wrap(
                scrollResponse -> processScrollResultsAndCollectResourceIds(
                    collectedResourceIds,
                    scroll,
                    scrollResponse.getScrollId(),
                    scrollResponse.getHits().getHits(),
                    listener
                ),
                e -> clearScroll(scrollId, ActionListener.wrap(ignored -> listener.onFailure(e), ex -> {
                    e.addSuppressed(ex);
                    listener.onFailure(e);
                }))
            )
        );
    }

    /**
     * Recursively processes scroll results and collects resource sharing records.
     *
     * @param resourceSharingRecords Internal accumulator for resource sharing records
     * @param scroll               Scroll context
     * @param scrollId             Scroll ID
     * @param hits                 Search hits
     * @param listener             Listener to receive final set of resource sharing records
     */
    private void processScrollResultsAndCollectSharingRecords(
        User user,
        boolean isAdmin,
        String resourceIndex,
        String resourceType,
        Set<SharingRecord> resourceSharingRecords,
        Scroll scroll,
        String scrollId,
        SearchHit[] hits,
        ActionListener<Set<SharingRecord>> listener
    ) {
        if (hits == null || hits.length == 0) {
            clearScroll(scrollId, ActionListener.wrap(ignored -> listener.onResponse(resourceSharingRecords), listener::onFailure));
            return;
        }

        for (SearchHit hit : hits) {
            try (
                XContentParser parser = XContentHelper.createParser(
                    NamedXContentRegistry.EMPTY,
                    THROW_UNSUPPORTED_OPERATION,
                    hit.getSourceRef(),
                    XContentType.JSON
                )
            ) {
                parser.nextToken();
                ResourceSharing rs = ResourceSharing.fromXContent(parser);
                boolean canShare = canUserShare(user, isAdmin, rs, resourceType);
                resourceSharingRecords.add(new SharingRecord(rs, canShare));
            } catch (Exception e) {
                // TODO: Decide how strict should this failure be:
                // Option A: fail-fast
                // listener.onFailure(e); return;
                // Option B: log & skip bad docs
                LOGGER.warn("Failed to parse resource-sharing doc id={}", hit.getId(), e);
            }
        }

        final SearchScrollRequest scrollReq = new SearchScrollRequest(scrollId).scroll(scroll);
        client.searchScroll(
            scrollReq,
            ActionListener.wrap(
                sr -> processScrollResultsAndCollectSharingRecords(
                    user,
                    isAdmin,
                    resourceIndex,
                    resourceType,
                    resourceSharingRecords,
                    scroll,
                    sr.getScrollId(),
                    sr.getHits().getHits(),
                    listener
                ),
                e -> clearScroll(scrollId, ActionListener.wrap(ignored -> listener.onFailure(e), ex -> {
                    e.addSuppressed(ex);
                    listener.onFailure(e);
                }))
            )
        );
    }

    /**
     * Clears scroll context after scrolling is complete or on error.
     *
     * @param scrollId Scroll ID to clear
     * @param listener Listener to notify when clearing is done
     */
    private void clearScroll(String scrollId, ActionListener<Void> listener) {
        if (scrollId == null) {
            listener.onResponse(null);
            return;
        }

        ClearScrollRequest clearScrollRequest = new ClearScrollRequest();
        clearScrollRequest.addScrollId(scrollId);
        client.clearScroll(clearScrollRequest, ActionListener.wrap(r -> listener.onResponse(null), e -> {
            LOGGER.warn("Failed to clear scroll context", e);
            listener.onResponse(null);
        }));
    }

    // **** Check whether user can share this record further
    /** Resolve access-level for THIS resource type and check required action. */
    public boolean groupAllows(String resourceType, String accessLevel, String requiredAction) {
        return resourcePluginInfo.flattenedForType(resourceType).resolve(Set.of(accessLevel)).contains(requiredAction);
    }

    /**
     * Checks whether current user has sharing permission, i.e {@link ShareAction#NAME}
     */
    public boolean canUserShare(User user, boolean isAdmin, ResourceSharing resourceSharingRecord, String resourceType) {
        if (resourceSharingRecord == null) return false;

        if (isAdmin || resourceSharingRecord.isCreatedBy(user.getName())) return true;

        var sw = resourceSharingRecord.getShareWith();
        if (sw == null) return false;

        Set<String> users = Set.of(user.getName());
        Set<String> roles = new HashSet<>(user.getSecurityRoles());
        Set<String> backend = new HashSet<>(user.getRoles());

        for (String level : sw.getSharingInfo().keySet()) {
            // first check if this level has share action present
            if (!groupAllows(resourceType, level, ShareAction.NAME)) continue;

            // second, if share action is present, then check whether it access-level is shared with the user through the user's name, roles
            // or backend_roles.
            if (resourceSharingRecord.isSharedWithEntity(Recipient.USERS, users, level)) return true;
            if (resourceSharingRecord.isSharedWithEntity(Recipient.ROLES, roles, level)) return true;
            if (resourceSharingRecord.isSharedWithEntity(Recipient.BACKEND_ROLES, backend, level)) return true;
        }
        return false;
    }

    /**
     * Brings {@code all_shared_principals} in step with a record just written, then answers the caller with that record.
     * A missing resource is reported as it is; any other failure says the record was written and the field was not.
     *
     * @param resourceIndex the index that holds the resource
     * @param sharingInfo   the record just written
     * @param version       resource document version to start from, or {@link ResourceVersion#UNKNOWN} to read it
     * @param retryable     whether repeating the request rewrites the field; a create cannot be repeated
     * @param listener      the caller to answer
     */
    private void syncThenRespond(
        String resourceIndex,
        ResourceSharing sharingInfo,
        ResourceVersion version,
        boolean retryable,
        ActionListener<ResourceSharing> listener
    ) {
        String resourceId = sharingInfo.getResourceId();
        ActionListener<Boolean> respond = ActionListener.wrap(written -> {
            if (written) {
                listener.onResponse(sharingInfo);
            } else {
                listener.onFailure(visibilityUpdateFailed(resourceId, retryable ? RETRY_REPAIRS : NEXT_WRITE_REPAIRS, null));
            }
        }, e -> {
            LOGGER.error("Failed to update principals field in [{}] for resource [{}]", resourceIndex, resourceId, e);
            listener.onFailure(visibilityFailure(resourceId, retryable ? RETRY_REPAIRS : NEXT_WRITE_REPAIRS, e));
        });
        if (version.isKnown()) {
            // The version predates the record write, so the record in hand cannot be older than what that version guards
            syncFromCreatedRecord(resourceId, resourceIndex, sharingInfo, version, respond);
        } else {
            syncResourceVisibility(resourceId, resourceIndex, ResourceVersion.UNKNOWN, respond);
        }
    }

}
