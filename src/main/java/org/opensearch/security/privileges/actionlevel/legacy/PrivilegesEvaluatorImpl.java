/*
 * Copyright 2015-2018 _floragunn_ GmbH
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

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

package org.opensearch.security.privileges.actionlevel.legacy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.IndicesRequest;
import org.opensearch.action.admin.cluster.shards.ClusterSearchShardsRequest;
import org.opensearch.action.admin.cluster.snapshots.restore.RestoreSnapshotRequest;
import org.opensearch.action.admin.indices.alias.IndicesAliasesAction;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest.AliasActions;
import org.opensearch.action.admin.indices.create.AutoCreateAction;
import org.opensearch.action.admin.indices.create.CreateIndexAction;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.delete.DeleteIndexAction;
import org.opensearch.action.admin.indices.mapping.get.GetFieldMappingsRequest;
import org.opensearch.action.admin.indices.mapping.put.AutoPutMappingAction;
import org.opensearch.action.admin.indices.mapping.put.PutMappingAction;
import org.opensearch.action.admin.indices.resolve.ResolveIndexAction;
import org.opensearch.action.admin.indices.settings.describe.IndicesDescribeSettingsAction;
import org.opensearch.action.bulk.BulkAction;
import org.opensearch.action.bulk.BulkItemRequest;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkShardRequest;
import org.opensearch.action.delete.DeleteAction;
import org.opensearch.action.fieldcaps.FieldCapabilitiesRequest;
import org.opensearch.action.get.MultiGetAction;
import org.opensearch.action.index.IndexAction;
import org.opensearch.action.search.MultiSearchAction;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchScrollAction;
import org.opensearch.action.support.ActionRequestMetadata;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.action.termvectors.MultiTermVectorsAction;
import org.opensearch.action.update.UpdateAction;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.Strings;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.index.reindex.ReindexAction;
import org.opensearch.script.mustache.RenderSearchTemplateAction;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.privileges.ActionPrivileges;
import org.opensearch.security.privileges.CompiledRoles;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.IndicesRequestResolver;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluator;
import org.opensearch.security.privileges.PrivilegesEvaluatorResponse;
import org.opensearch.security.privileges.RoleMapper;
import org.opensearch.security.privileges.actionlevel.RoleBasedActionPrivileges;
import org.opensearch.security.privileges.actionlevel.RuntimeOptimizedActionPrivileges;
import org.opensearch.security.privileges.actionlevel.SubjectBasedActionPrivileges;
import org.opensearch.security.privileges.actionlevel.legacy.IndexResolverReplacer.Resolved;
import org.opensearch.security.securityconf.FlattenedActionGroups;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.security.user.User;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.RemoteClusterService;

import static org.opensearch.security.OpenSearchSecurityPlugin.traceAction;
import static org.opensearch.security.support.ConfigConstants.OPENSEARCH_SECURITY_DLS_REQUEST_HEADERS;

/**
 * The current implementation for action privilege evaluation.
 * <p>
 * Moved from https://github.com/opensearch-project/security/blob/062ea716d10240cc50d01735f457523a61393a59/src/main/java/org/opensearch/security/privileges/PrivilegesEvaluator.java
 */
@Deprecated
public class PrivilegesEvaluatorImpl implements PrivilegesEvaluator {

    static final WildcardMatcher DNFOF_MATCHER = WildcardMatcher.from(
        ImmutableList.of(
            "indices:data/read/*",
            "indices:admin/mappings/fields/get*",
            "indices:admin/shards/search_shards",
            "indices:admin/resolve/index",
            "indices:monitor/settings/get",
            "indices:monitor/stats",
            "indices:admin/aliases/get"
        )
    );

    private static final WildcardMatcher ACTION_MATCHER = WildcardMatcher.from("indices:data/read/*search*");

    /**
     * indices:* actions that are evaluated as cluster permissions although they live in the indices: namespace: the
     * request either names no index or spans indices as one request. Exact action names only; prefixes are checked
     * in {@link #isClusterPerm(String)}.
     */
    private static final Set<String> CLUSTER_LEVEL_INDICES_ACTIONS = ImmutableSet.of(
        BulkAction.NAME,
        MultiGetAction.NAME,
        MultiTermVectorsAction.NAME,
        ReindexAction.NAME,
        RenderSearchTemplateAction.NAME,
        IndicesDescribeSettingsAction.NAME
    );

    private static final IndicesOptions ALLOW_EMPTY = IndicesOptions.fromOptions(true, true, false, false);

    protected final Logger log = LogManager.getLogger(this.getClass());
    private final Supplier<ClusterState> clusterStateSupplier;

    private final IndexNameExpressionResolver resolver;

    private final AuditLog auditLog;
    private final ThreadContext threadContext;
    private final ThreadPool threadPool;

    private PrivilegesInterceptor privilegesInterceptor;

    private final boolean checkSnapshotRestoreWritePrivileges;

    private final IndexResolverReplacer irr;
    private final SnapshotRestoreEvaluator snapshotRestoreEvaluator;
    private final SystemIndexAccessEvaluator systemIndexAccessEvaluator;
    private final ProtectedIndexAccessEvaluator protectedIndexAccessEvaluator;
    private final TermsAggregationEvaluator termsAggregationEvaluator;
    private final PitPrivilegesEvaluator pitPrivilegesEvaluator;
    private final Settings settings;
    private final AtomicReference<RoleBasedActionPrivileges> actionPrivileges = new AtomicReference<>();
    private final ImmutableMap<String, ActionPrivileges> pluginIdToActionPrivileges;
    private final Map<String, ActionPrivileges> tokenIdToActionPrivileges;
    private final RoleMapper roleMapper;
    private final IndicesRequestResolver indicesRequestResolver;

    private volatile boolean dnfofEnabled = false;
    private volatile boolean dnfofForEmptyResultsEnabled = false;
    private volatile String filteredAliasMode = null;

    public PrivilegesEvaluatorImpl(CoreDependencies coreDependencies, DynamicDependencies dynamicDependencies) {

        super();
        this.resolver = coreDependencies.indexNameExpressionResolver();
        this.auditLog = coreDependencies.auditLog();
        this.roleMapper = coreDependencies.roleMapper();
        this.threadContext = coreDependencies.threadContext();
        this.threadPool = coreDependencies.threadPool();
        this.clusterStateSupplier = coreDependencies.clusterStateSupplier();
        this.settings = coreDependencies.settings();
        this.indicesRequestResolver = new IndicesRequestResolver(coreDependencies.indexNameExpressionResolver());

        this.checkSnapshotRestoreWritePrivileges = settings.getAsBoolean(
            ConfigConstants.SECURITY_CHECK_SNAPSHOT_RESTORE_WRITE_PRIVILEGES,
            ConfigConstants.SECURITY_DEFAULT_CHECK_SNAPSHOT_RESTORE_WRITE_PRIVILEGES
        );

        Supplier<Boolean> isLocalNodeElectedClusterManager = () -> coreDependencies.clusterStateSupplier()
            .get()
            .nodes()
            .isLocalNodeElectedClusterManager();

        this.irr = new IndexResolverReplacer(
            coreDependencies.indexNameExpressionResolver(),
            coreDependencies.clusterStateSupplier(),
            isLocalNodeElectedClusterManager
        );
        snapshotRestoreEvaluator = new SnapshotRestoreEvaluator(settings, auditLog, isLocalNodeElectedClusterManager);
        systemIndexAccessEvaluator = new SystemIndexAccessEvaluator(
            settings,
            auditLog,
            irr,
            coreDependencies.clusterService().getClusterSettings()
        );
        protectedIndexAccessEvaluator = new ProtectedIndexAccessEvaluator(settings, auditLog);
        termsAggregationEvaluator = new TermsAggregationEvaluator();
        pitPrivilegesEvaluator = new PitPrivilegesEvaluator();

        this.tokenIdToActionPrivileges = dynamicDependencies.tokenIdToActionPrivileges();
        this.pluginIdToActionPrivileges = createActionPrivileges(
            dynamicDependencies.pluginIdToPrivileges(),
            dynamicDependencies.staticActionGroups()
        );
        this.updateConfiguration(
            dynamicDependencies.actionGroups(),
            dynamicDependencies.rolesConfiguration(),
            dynamicDependencies.generalConfiguration()
        );

        this.privilegesInterceptor = new PrivilegesInterceptor(
            resolver,
            coreDependencies.clusterStateSupplier(),
            coreDependencies.client(),
            threadPool,
            dynamicDependencies.tenantPrivilegesSupplier(),
            dynamicDependencies.multiTenancyConfigurationSupplier()
        );
    }

    @Override
    public PrivilegeEvaluationMode mode() {
        return PrivilegeEvaluationMode.LEGACY;
    }

    @Override
    public void updateConfiguration(
        FlattenedActionGroups flattenedActionGroups,
        CompiledRoles roles,
        GlobalDynamicSettings globalDynamicSettings
    ) {
        this.dnfofEnabled = globalDynamicSettings.dnfofEnabled;
        this.dnfofForEmptyResultsEnabled = globalDynamicSettings.dnfofForEmptyResultsEnabled;
        this.filteredAliasMode = globalDynamicSettings.filteredAliasMode;
        this.irr.updateConfig(globalDynamicSettings);

        try {
            RoleBasedActionPrivileges actionPrivileges = new RoleBasedActionPrivileges(
                roles,
                RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
                settings,
                true
            );
            Metadata metadata = clusterStateSupplier.get().metadata();
            actionPrivileges.updateStatefulIndexPrivileges(metadata.getIndicesLookup(), metadata.version());
            RoleBasedActionPrivileges oldInstance = this.actionPrivileges.getAndSet(actionPrivileges);

            if (oldInstance != null) {
                oldInstance.clusterStateMetadataDependentPrivileges().shutdown();
            }
        } catch (Exception e) {
            log.error("Error while updating ActionPrivileges", e);
        }

    }

    @Override
    public void updateClusterStateMetadata(Supplier<ClusterState> clusterStateSupplier) {
        RoleBasedActionPrivileges actionPrivileges = this.actionPrivileges.get();
        if (actionPrivileges != null) {
            actionPrivileges.clusterStateMetadataDependentPrivileges().updateClusterStateMetadataAsync(clusterStateSupplier, threadPool);
        }
    }

    @Override
    public void shutdown() {
        RoleBasedActionPrivileges roleBasedActionPrivileges = this.actionPrivileges.get();
        if (roleBasedActionPrivileges != null) {
            roleBasedActionPrivileges.clusterStateMetadataDependentPrivileges().shutdown();
        }
    }

    @Override
    public PrivilegesEvaluationContext createContext(User user, String action) {
        return createContext(user, action, null, null, null);
    }

    @Override
    public PrivilegesEvaluationContext createContext(
        User user,
        String action0,
        ActionRequest request,
        ActionRequestMetadata<?, ?> actionRequestMetadata,
        Task task
    ) {
        TransportAddress caller = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS);

        ActionPrivileges actionPrivileges;
        ImmutableSet<String> mappedRoles;

        if (user.isPluginUser()) {
            mappedRoles = ImmutableSet.of();
            actionPrivileges = this.pluginIdToActionPrivileges.getOrDefault(user.getName(), ActionPrivileges.EMPTY);
        } else if (user.isApiTokenRequest()) {
            mappedRoles = ImmutableSet.of();
            actionPrivileges = this.tokenIdToActionPrivileges.getOrDefault(user.getName(), ActionPrivileges.EMPTY);
        } else {
            mappedRoles = this.roleMapper.map(user, caller);
            actionPrivileges = this.actionPrivileges.get();
        }
        return new PrivilegesEvaluationContext(
            user,
            mappedRoles,
            action0,
            request,
            actionRequestMetadata,
            task,
            resolver,
            indicesRequestResolver,
            clusterStateSupplier,
            actionPrivileges,
            threadContext.getTransient(OPENSEARCH_SECURITY_DLS_REQUEST_HEADERS)
        );
    }

    @Override
    public PrivilegesEvaluatorResponse evaluate(PrivilegesEvaluationContext context) {
        String action0 = context.getAction();
        ImmutableSet<String> mappedRoles = context.getMappedRoles();
        User user = context.getUser();
        ActionRequest request = context.getRequest();
        Task task = context.getTask();

        if (action0.startsWith("internal:indices/admin/upgrade")) {
            action0 = "indices:admin/upgrade";
        }

        if (AutoCreateAction.NAME.equals(action0)) {
            action0 = CreateIndexAction.NAME;
        }

        if (AutoPutMappingAction.NAME.equals(action0)) {
            action0 = PutMappingAction.NAME;
        }

        PrivilegesEvaluatorResponse presponse;

        final boolean isDebugEnabled = log.isDebugEnabled();
        if (isDebugEnabled) {
            log.debug("Evaluate permissions for {}", user);
            log.debug("Action: {} ({})", action0, request.getClass().getSimpleName());
            log.debug("Mapped roles: {}", mappedRoles.toString());
        }

        ActionPrivileges actionPrivileges = context.getActionPrivileges();

        if (request instanceof BulkRequest && (Strings.isNullOrEmpty(user.getRequestedTenant()))) {
            // Shortcut for bulk actions. The details are checked on the lower level of the BulkShardRequests (Action
            // indices:data/write/bulk[s]).
            // This shortcut is only possible if the default tenant is selected, as we might need to rewrite the request for non-default
            // tenants.
            // No further access check for the default tenant is necessary, as access will be also checked on the TransportShardBulkAction
            // level.

            presponse = actionPrivileges.hasClusterPrivilege(context, action0);

            if (!presponse.isAllowed()) {
                log.info(
                    "No cluster-level perm match for {} [Action [{}]] [RolesChecked {}]. No permissions for {}",
                    user,
                    action0,
                    mappedRoles,
                    presponse.getMissingPrivileges()
                );
            }
            return presponse;
        }

        // An action can report that its request names indices of other clusters (core TransportIndicesResolvingAction):
        // they resolve as remote, as for a search.
        final boolean remoteIndicesDeclared = declaresRemoteIndices(context);
        final Resolved requestedResolved = this.irr.resolveRequest(request, remoteIndicesDeclared);

        log.debug("RequestedResolved : {}", requestedResolved);

        // check snapshot/restore requests
        // NOTE: Has to go first as restore request could be for protected and/or system indices and the request may
        // fail with 403 if system index or protected index evaluators are triggered first
        presponse = snapshotRestoreEvaluator.evaluate(request, task, action0);
        if (presponse != null) {
            return presponse;
        }

        // System index access
        presponse = systemIndexAccessEvaluator.evaluate(request, task, action0, requestedResolved, context, actionPrivileges, user);
        if (presponse != null) {
            return presponse;
        }

        // Protected index access
        presponse = protectedIndexAccessEvaluator.evaluate(request, task, action0, requestedResolved, mappedRoles);
        if (presponse != null) {
            return presponse;
        }

        // check access for point in time requests
        presponse = pitPrivilegesEvaluator.evaluate(request, context, actionPrivileges, action0, irr);
        if (presponse != null) {
            return presponse;
        }

        final boolean dnfofEnabled = this.dnfofEnabled;

        log.trace("dnfof enabled? {}", dnfofEnabled);

        final boolean serviceAccountUser = user.isServiceAccount();
        if (isClusterPerm(action0)) {
            if (serviceAccountUser) {
                log.info("{} is a service account which doesn't have access to cluster level permission: {}", user, action0);
                return PrivilegesEvaluatorResponse.insufficient(action0);
            }

            presponse = actionPrivileges.hasClusterPrivilege(context, action0);

            if (!presponse.isAllowed()) {
                log.info(
                    "No cluster-level perm match for {} {} [Action [{}]] [RolesChecked {}]. No permissions for {}",
                    user,
                    requestedResolved,
                    action0,
                    mappedRoles,
                    presponse.getMissingPrivileges()
                );
                return presponse;
            } else {

                if (request instanceof RestoreSnapshotRequest && checkSnapshotRestoreWritePrivileges) {
                    log.debug("Normally allowed but we need to apply some extra checks for a restore request.");

                } else {
                    final PrivilegesInterceptor.ReplaceResult replaceResult = privilegesInterceptor.replaceDashboardsIndex(
                        request,
                        action0,
                        user,
                        requestedResolved,
                        context
                    );

                    log.debug("Result from privileges interceptor for cluster perm: {}", replaceResult);

                    if (!replaceResult.continueEvaluation) {
                        if (replaceResult.accessDenied) {
                            auditLog.logMissingPrivileges(action0, request, task);
                            return PrivilegesEvaluatorResponse.insufficient(action0);
                        } else {
                            return PrivilegesEvaluatorResponse.ok().with(replaceResult.createIndexRequestBuilder);
                        }
                    }
                    log.debug("Allowed because we have cluster permissions for {}", action0);

                    return PrivilegesEvaluatorResponse.ok();
                }
            }
        }

        if (checkDocAllowListHeader(user, action0, request)) {
            return PrivilegesEvaluatorResponse.ok();
        }

        // term aggregations
        presponse = termsAggregationEvaluator.evaluate(requestedResolved, request, context, actionPrivileges);
        if (presponse != null) {
            return presponse;
        }

        ImmutableSet<String> allIndexPermsRequired = evaluateAdditionalIndexPermissions(request, action0);

        log.debug("Requested {}", allIndexPermsRequired);
        log.debug("Requested resolved index types: {}", requestedResolved);
        log.debug("Security roles: {}", mappedRoles);

        // TODO exclude Security index

        final PrivilegesInterceptor.ReplaceResult replaceResult = privilegesInterceptor.replaceDashboardsIndex(
            request,
            action0,
            user,
            requestedResolved,
            context
        );

        log.debug("Result from privileges interceptor: {}", replaceResult);

        if (!replaceResult.continueEvaluation) {
            if (replaceResult.accessDenied) {
                auditLog.logMissingPrivileges(action0, request, task);
                return PrivilegesEvaluatorResponse.insufficient(action0);
            } else {
                return PrivilegesEvaluatorResponse.ok().with(replaceResult.createIndexRequestBuilder);
            }
        }

        boolean dnfofPossible = dnfofEnabled && DNFOF_MATCHER.test(action0);

        presponse = actionPrivileges.hasIndexPrivilege(context, allIndexPermsRequired, requestedResolved.toResolvedIndices(context));

        if (presponse.isPartiallyOk()) {
            if (dnfofPossible) {
                if (irr.replace(request, true, remoteIndicesDeclared, presponse.getAvailableIndices())) {
                    return PrivilegesEvaluatorResponse.ok();
                }
            }
        } else if (!presponse.isAllowed()) {
            if (dnfofPossible && this.dnfofForEmptyResultsEnabled && request instanceof IndicesRequest.Replaceable) {
                ((IndicesRequest.Replaceable) request).indices(new String[0]);

                if (request instanceof SearchRequest) {
                    ((SearchRequest) request).indicesOptions(ALLOW_EMPTY);
                } else if (request instanceof ClusterSearchShardsRequest) {
                    ((ClusterSearchShardsRequest) request).indicesOptions(ALLOW_EMPTY);
                } else if (request instanceof GetFieldMappingsRequest) {
                    ((GetFieldMappingsRequest) request).indicesOptions(ALLOW_EMPTY);
                }

                return PrivilegesEvaluatorResponse.ok();
            }
        }

        if (presponse.isAllowed()) {
            if (checkFilteredAliases(requestedResolved, action0, isDebugEnabled)) {
                return PrivilegesEvaluatorResponse.insufficient(action0);
            }

            log.debug("Allowed because we have all indices permissions for {}", action0);

        } else {
            log.info(
                "No {}-level perm match for {} {}: {} [Action [{}]] [RolesChecked {}]",
                "index",
                user,
                requestedResolved,
                presponse.getReason(),
                action0,
                mappedRoles
            );
            log.info("Index to privilege matrix:\n{}", presponse.getPrivilegeMatrix());
            if (presponse.hasEvaluationExceptions()) {
                log.info("Evaluation errors:\n{}", presponse.getEvaluationExceptionInfo());
            }
        }

        return presponse;
    }

    @Override
    public boolean notFailOnForbiddenEnabled() {
        return dnfofEnabled;
    }

    /**
     * True when the action of the request reports, through core's {@code TransportIndicesResolvingAction}, indices of
     * other clusters for it. Asked only for a request that names one ({@code remote:index}) and is not a search, field
     * capabilities or resolve request, whose remote names resolve as remote already; so other requests cost nothing.
     */
    boolean declaresRemoteIndices(PrivilegesEvaluationContext context) {
        ActionRequest request = context.getRequest();
        if (request instanceof SearchRequest
            || request instanceof FieldCapabilitiesRequest
            || request instanceof ResolveIndexAction.Request
            || !(request instanceof IndicesRequest indicesRequest)
            || !namesAnotherCluster(indicesRequest.indices())) {
            return false;
        }
        try {
            return context.getResolvedIndices() instanceof ResolvedIndices resolved && !resolved.remote().isEmpty();
        } catch (RuntimeException e) {
            // As before: the names of other clusters resolve as local names.
            log.debug("Could not resolve the indices of {}", request.getClass().getName(), e);
            return false;
        }
    }

    private static boolean namesAnotherCluster(String[] names) {
        if (names != null) {
            for (String name : names) {
                if (name != null && name.indexOf(RemoteClusterService.REMOTE_CLUSTER_INDEX_SEPARATOR) > 0) {
                    return true;
                }
            }
        }
        return false;
    }

    private ImmutableSet<String> evaluateAdditionalIndexPermissions(final ActionRequest request, final String originalAction) {
        ImmutableSet.Builder<String> additionalPermissionsRequired = ImmutableSet.builder();

        if (!isClusterPerm(originalAction)) {
            additionalPermissionsRequired.add(originalAction);
        }

        if (request instanceof ClusterSearchShardsRequest) {
            additionalPermissionsRequired.add(SearchAction.NAME);
        }

        if (request instanceof BulkShardRequest) {
            BulkShardRequest bsr = (BulkShardRequest) request;
            for (BulkItemRequest bir : bsr.items()) {
                switch (bir.request().opType()) {
                    case CREATE:
                        additionalPermissionsRequired.add(IndexAction.NAME);
                        break;
                    case INDEX:
                        additionalPermissionsRequired.add(IndexAction.NAME);
                        break;
                    case DELETE:
                        additionalPermissionsRequired.add(DeleteAction.NAME);
                        break;
                    case UPDATE:
                        additionalPermissionsRequired.add(UpdateAction.NAME);
                        break;
                }
            }
        }

        if (request instanceof IndicesAliasesRequest) {
            IndicesAliasesRequest bsr = (IndicesAliasesRequest) request;
            for (AliasActions bir : bsr.getAliasActions()) {
                switch (bir.actionType()) {
                    case REMOVE_INDEX:
                        additionalPermissionsRequired.add(DeleteIndexAction.NAME);
                        break;
                    default:
                        break;
                }
            }
        }

        if (request instanceof CreateIndexRequest) {
            CreateIndexRequest cir = (CreateIndexRequest) request;
            if (cir.aliases() != null && !cir.aliases().isEmpty()) {
                additionalPermissionsRequired.add(IndicesAliasesAction.NAME);
            }
        }

        if (request instanceof RestoreSnapshotRequest && checkSnapshotRestoreWritePrivileges) {
            additionalPermissionsRequired.addAll(ConfigConstants.SECURITY_SNAPSHOT_RESTORE_NEEDED_WRITE_PRIVILEGES);
        }

        ImmutableSet<String> result = additionalPermissionsRequired.build();

        if (result.size() > 1) {
            traceAction("Additional permissions required: {}", result);
            log.debug("Additional permissions required: {}", result);
        }

        return result;
    }

    @Override
    public boolean isClusterPermission(String action) {
        return isClusterPerm(action);
    }

    public static boolean isClusterPerm(String action0) {
        return (action0.startsWith("cluster:")
            || action0.startsWith("indices:admin/template/")
            || action0.startsWith("indices:admin/index_template/")
            || action0.startsWith(SearchScrollAction.NAME)
            || action0.startsWith(MultiSearchAction.NAME)
            || CLUSTER_LEVEL_INDICES_ACTIONS.contains(action0)
            || !action0.startsWith("indices:"));
    }

    private boolean checkFilteredAliases(Resolved requestedResolved, String action, boolean isDebugEnabled) {
        final String faMode = this.filteredAliasMode;// getConfigSettings().dynamic.filtered_alias_mode;

        if (!"disallow".equals(faMode)) {
            return false;
        }

        if (!ACTION_MATCHER.test(action)) {
            return false;
        }

        Iterable<IndexMetadata> indexMetaDataCollection;

        if (requestedResolved.isLocalAll()) {
            indexMetaDataCollection = new Iterable<IndexMetadata>() {
                @Override
                public Iterator<IndexMetadata> iterator() {
                    return clusterStateSupplier.get().getMetadata().getIndices().values().iterator();
                }
            };
        } else {
            Set<IndexMetadata> indexMetaDataSet = new HashSet<>(requestedResolved.getAllIndices().size());

            for (String requestAliasOrIndex : requestedResolved.getAllIndices()) {
                IndexMetadata indexMetaData = clusterStateSupplier.get().getMetadata().getIndices().get(requestAliasOrIndex);
                if (indexMetaData == null) {
                    log.debug("{} does not exist in cluster metadata", requestAliasOrIndex);
                    continue;
                }

                indexMetaDataSet.add(indexMetaData);
            }

            indexMetaDataCollection = indexMetaDataSet;
        }
        // check filtered aliases
        for (IndexMetadata indexMetaData : indexMetaDataCollection) {

            final List<AliasMetadata> filteredAliases = new ArrayList<AliasMetadata>();

            final Map<String, AliasMetadata> aliases = indexMetaData.getAliases();

            if (aliases != null && aliases.size() > 0) {
                log.debug("Aliases for {}: {}", indexMetaData.getIndex().getName(), aliases);

                final Iterator<String> it = aliases.keySet().iterator();
                while (it.hasNext()) {
                    final String alias = it.next();
                    final AliasMetadata aliasMetadata = aliases.get(alias);

                    if (aliasMetadata != null && aliasMetadata.filteringRequired()) {
                        filteredAliases.add(aliasMetadata);
                        log.debug("{} is a filtered alias {}", alias, aliasMetadata.getFilter());

                    } else {
                        log.debug("{} is not an alias or does not have a filter", alias);

                    }
                }
            }

            if (filteredAliases.size() > 1 && ACTION_MATCHER.test(action)) {
                log.error(
                    "More than one ({}) filtered alias found for same index ({}). This is currently not supported. Aliases: {}",
                    filteredAliases.size(),
                    indexMetaData.getIndex().getName(),
                    toString(filteredAliases)
                );
                return true;
            }
        } // end-for

        return false;
    }

    private boolean checkDocAllowListHeader(User user, String action, ActionRequest request) {
        return DocumentAllowList.isAllowed(request, threadContext);
    }

    private List<String> toString(List<AliasMetadata> aliases) {
        if (aliases == null || aliases.size() == 0) {
            return Collections.emptyList();
        }

        final List<String> ret = new ArrayList<>(aliases.size());

        for (final AliasMetadata amd : aliases) {
            if (amd != null) {
                ret.add(amd.alias());
            }
        }

        return Collections.unmodifiableList(ret);
    }

    private static ImmutableMap<String, ActionPrivileges> createActionPrivileges(
        Map<String, SubjectBasedActionPrivileges.PrivilegeSpecification> pluginIdToRolePrivileges,
        FlattenedActionGroups staticActionGroups
    ) {
        Map<String, SubjectBasedActionPrivileges> result = new HashMap<>(pluginIdToRolePrivileges.size());

        for (Map.Entry<String, SubjectBasedActionPrivileges.PrivilegeSpecification> entry : pluginIdToRolePrivileges.entrySet()) {
            result.put(
                entry.getKey(),
                new SubjectBasedActionPrivileges(
                    entry.getValue().role,
                    entry.getValue().hasIndexFullPrivileges,
                    staticActionGroups,
                    RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
                    true
                )
            );
        }

        return ImmutableMap.copyOf(result);
    }

}
