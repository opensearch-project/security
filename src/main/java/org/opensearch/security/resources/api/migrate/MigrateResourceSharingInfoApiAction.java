/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources.api.migrate;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.search.ClearScrollRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchScrollRequest;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.ConstantScoreQueryBuilder;
import org.opensearch.index.query.ExistsQueryBuilder;
import org.opensearch.index.query.IdsQueryBuilder;
import org.opensearch.index.query.MatchAllQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.TermQueryBuilder;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.Scroll;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.fetch.subphase.FetchSourceContext;
import org.opensearch.security.dlic.rest.api.AbstractApiAction;
import org.opensearch.security.dlic.rest.api.Endpoint;
import org.opensearch.security.dlic.rest.api.RequestHandler;
import org.opensearch.security.dlic.rest.api.RestApiAuthorizationEvaluator;
import org.opensearch.security.dlic.rest.api.SecurityApiDependencies;
import org.opensearch.security.dlic.rest.support.Utils;
import org.opensearch.security.dlic.rest.validation.EndpointValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.dlic.rest.validation.ValidationResult;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.queries.QueryBuilderTraverser;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.resources.ResourceSharingIndexHandler;
import org.opensearch.security.resources.ResourceVersion;
import org.opensearch.security.resources.api.share.ShareAction;
import org.opensearch.security.resources.api.share.ShareRequest;
import org.opensearch.security.resources.sharing.CreatedBy;
import org.opensearch.security.resources.sharing.Recipient;
import org.opensearch.security.resources.sharing.Recipients;
import org.opensearch.security.resources.sharing.ResourceSharing;
import org.opensearch.security.resources.sharing.ShareWith;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.spi.resources.ResourceProvider;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import tools.jackson.databind.JsonNode;

import static org.opensearch.rest.RestRequest.Method.POST;
import static org.opensearch.security.dlic.rest.api.Responses.badRequestMessage;
import static org.opensearch.security.dlic.rest.api.Responses.ok;
import static org.opensearch.security.dlic.rest.api.Responses.payload;
import static org.opensearch.security.dlic.rest.api.Responses.response;
import static org.opensearch.security.dlic.rest.api.RestApiAuthorizationEvaluator.RESOURCE_MIGRATE_ACTION;
import static org.opensearch.security.dlic.rest.support.Utils.addRoutesPrefix;

/**
 * This REST api allows REST admins to migrate resource-sharing information from plugin indices to the resource-sharing indices managed by security plugin.
 * @apiNote Only super-admins or REST admins can invoke this api.
 * A record with no owner of its own takes it from its parent's record when the provider declares a parent, else from default_owner.
 * Defines:
 *  - POST `_plugins/_security/api/resources/migrate`
 *      {
 *          source_index: "abc",                                    // name of plugin index
 *          username_path: "/path/to/username/node",                // path to user-name in resource document in the plugin index
 *          backend_roles_path: "/path/to/user_backend-roles/node"  // path to backend-roles in resource document in the plugin index
 *          default_owner: "<user-name>"                            // default owner when username_path is not available
 *          default_access_level: "<some-default-access-level>"     // optional: overrides the default access-level defined in resource-access-levels.yml
 *          query: { ... }                                          // optional: migrates only the documents that match this query
 *          general_access: { "<type>": "<access-level>" }          // optional: gives every migrated record of the type this general access
 *      }
 *   - Response:
 *      200 OK Migration Complete. migrated %d; backfilledExisting %d; skippedNoType %s; skippedExisting %s; failed %d // migrate -> newly created records, backfilledExisting -> pre-existing records that gained workspace membership, skippedNoType -> records with no type, skippedExisting -> records already migrated with nothing to backfill, failed -> records that failed to migrate
 */
public class MigrateResourceSharingInfoApiAction extends AbstractApiAction {

    private static final Logger LOGGER = LogManager.getLogger(MigrateResourceSharingInfoApiAction.class);

    private static final List<Route> routes = addRoutesPrefix(ImmutableList.of(new Route(POST, "/resources/migrate")));

    /** The number of parent records read in one multi-get. */
    private static final int PARENT_FETCH_BATCH_SIZE = 1_000;

    /** The query types a migrate {@code query} can use. A {@code terms} query must not use a lookup. */
    private static final Set<Class<? extends QueryBuilder>> DOCUMENT_FILTER_TYPES = Set.of(
        BoolQueryBuilder.class,
        ConstantScoreQueryBuilder.class,
        TermQueryBuilder.class,
        TermsQueryBuilder.class,
        ExistsQueryBuilder.class,
        IdsQueryBuilder.class,
        MatchAllQueryBuilder.class
    );

    private final ResourceSharingIndexHandler sharingIndexHandler;
    private final ResourcePluginInfo resourcePluginInfo;

    public MigrateResourceSharingInfoApiAction(
        ClusterService clusterService,
        ThreadPool threadPool,
        SecurityApiDependencies securityApiDependencies,
        ResourceSharingIndexHandler sharingIndexHandler,
        ResourcePluginInfo resourcePluginInfo
    ) {
        super(Endpoint.RESOURCE_SHARING, clusterService, threadPool, securityApiDependencies);
        this.sharingIndexHandler = sharingIndexHandler;
        this.requestHandlersBuilder.configureRequestHandlers(this::migrateApiRequestHandlers);
        this.resourcePluginInfo = resourcePluginInfo;
    }

    @Override
    public List<Route> routes() {
        return routes;
    }

    @Override
    protected CType<?> getConfigType() {
        return null;
    }

    private void migrateApiRequestHandlers(RequestHandler.RequestHandlersBuilder b) {
        b.withAccessHandler(this::accessHandler).allMethodsNotImplemented().override(POST, this::handleMigrate);
    }

    boolean accessHandler(final RestRequest request) {
        if (request.method() == POST) {
            return securityApiDependencies.restApiAuthorizationEvaluator().isCurrentUserAdminFor(endpoint, RESOURCE_MIGRATE_ACTION);
        } else {
            return false;
        }
    }

    private void handleMigrate(RestChannel channel, RestRequest request, Client client) throws IOException {
        endpointValidator.createRequestContentValidator()
            .validate(request)
            // 1. read the old sharing docs
            .map(pair -> loadCurrentSharingInfo(request, client))
            // 2. transform and index the new ResourceSharing records
            .map(sourceInfo -> createNewSharingRecords(sourceInfo, client))
            // 3. send the response
            .valid(stats -> { ok(channel, stats); })
            .error((status, toXContent) -> response(channel, status, toXContent));
    }

    /**
     * This method:
     *      1. Pulls "source_index" from request body
     *      2. Does a match_all search (up to 10k) in the "source_index"
     *      3. Create a SourceDoc for each raw doc
     *      4. Returns an object of the source index name, the default owner name, the mapping of type to default access level and the list of source docs.
     */
    private ValidationResult<ValidationResultArg> loadCurrentSharingInfo(RestRequest request, Client client) throws IOException {
        JsonNode body = Utils.toJsonNode(request.content().utf8ToString());

        // Extract fields - validation already done by RequestContentValidator framework via FieldConfiguration
        String sourceIndex = body.get("source_index").asText();

        // Request-level owner paths (username_path / backend_roles_path) are still required at the
        // schema layer, preserving backward compatibility for single-type-per-index callers.
        // ResourceProviders may override them per-type via ownerNamePath() / ownerBackendRolesPath()
        // when a single request needs to attribute owners for multiple types sharing an index.
        String userNamePath = body.get("username_path").asText();
        String backendRolesPath = body.get("backend_roles_path").asText();

        // Optional field
        JsonNode defaultOwnerNode = body.get("default_owner");
        String defaultOwner = (defaultOwnerNode != null && !defaultOwnerNode.isNull()) ? defaultOwnerNode.asText() : null;

        // default_access_level is optional if all types have a registered default
        Map<String, String> typeToDefaultAccessLevel = typeToLevel(body, "default_access_level");

        Map<String, String> typeToGeneralAccessLevel = typeToLevel(body, "general_access");
        ValidationResult<ValidationResultArg> invalidGeneralAccess = validateAccessLevels(typeToGeneralAccessLevel);
        if (invalidGeneralAccess != null) {
            return invalidGeneralAccess;
        }
        try {
            typeToGeneralAccessLevel.forEach(
                (type, level) -> ShareRequest.rejectSharePermissionOnGeneralAccess(resourcePluginInfo, type, level)
            );
        } catch (IllegalArgumentException e) {
            return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage(e.getMessage()));
        }
        String typeOutsideIndex = typeOutsideIndex(typeToGeneralAccessLevel.keySet(), resourcePluginInfo, sourceIndex);
        if (typeOutsideIndex != null) {
            return ValidationResult.error(
                RestStatus.BAD_REQUEST,
                badRequestMessage("general_access: resource type [" + typeOutsideIndex + "] is not stored in " + sourceIndex)
            );
        }

        // Optional query that limits the migration to the documents that match it
        JsonNode queryNode = body.get("query");
        QueryBuilder documentFilter = QueryBuilders.matchAllQuery();
        if (queryNode != null && !queryNode.isNull()) {
            try {
                documentFilter = parseDocumentFilter(request.getXContentRegistry(), queryNode.toString());
            } catch (Exception e) {
                return ValidationResult.error(
                    RestStatus.BAD_REQUEST,
                    badRequestMessage("query must contain exactly one valid query DSL object: " + e.getMessage())
                );
            }
        }

        InheritFrom inheritFrom;
        try {
            inheritFrom = InheritFrom.parse(body.get("inherit_from"), resourcePluginInfo);
        } catch (IllegalArgumentException e) {
            return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage(e.getMessage()));
        }

        // Per-type owner paths. When a provider declares ownerNamePath()/ownerBackendRolesPath()
        // these take precedence over the request-level username_path/backend_roles_path so a
        // single migrate call can attribute owners for multiple types sharing one index.
        Map<String, String> typeToOwnerNamePath = new HashMap<>();
        Map<String, String> typeToOwnerBackendRolesPath = new HashMap<>();

        ValidationResult<ValidationResultArg> invalidDefaultAccess = validateAccessLevels(typeToDefaultAccessLevel);
        if (invalidDefaultAccess != null) {
            return invalidDefaultAccess;
        }
        for (String type : typeToDefaultAccessLevel.keySet()) {
            ResourceProvider provider = resourcePluginInfo.getRegisteredProvider(type);
            if (provider.ownerNamePath() != null) {
                typeToOwnerNamePath.put(type, provider.ownerNamePath());
            }
            if (provider.ownerBackendRolesPath() != null) {
                typeToOwnerBackendRolesPath.put(type, provider.ownerBackendRolesPath());
            }
        }

        // need to stash context because source index may be a system index
        try (ThreadContext.StoredContext ctx = threadPool.getThreadContext().stashContext()) {
            List<SourceDoc> results = new ArrayList<>();

            // 1) configure a 1-minute scroll
            Scroll scroll = new Scroll(TimeValue.timeValueMinutes(1L));
            // A caller's query can fail on some shards only, and the cleanup deletes the marked records of documents the
            // scan did not see, so the scan must see every shard
            SearchRequest searchRequest = new SearchRequest(sourceIndex).allowPartialSearchResults(false)
                .scroll(scroll)
                .source(
                    new SearchSourceBuilder().query(documentFilter)
                        .size(1_000)                 // batch size per scroll “page”
                        .seqNoAndPrimaryTerm(true)   // guards the workspace reconcile and the all_shared_principals write
                );

            // 2) execute first search
            SearchResponse searchResponse = client.search(searchRequest).actionGet();
            String scrollId = searchResponse.getScrollId();

            // 3) page through until no hits
            while (true) {
                SearchHit[] hits = searchResponse.getHits().getHits();
                if (hits == null || hits.length == 0) {
                    break;
                }
                for (SearchHit hit : hits) {
                    JsonNode rec = Utils.toJsonNode(hit.getSourceAsString());
                    String id = hit.getId();

                    // 1) Classify the doc's type first — subsequent owner-path resolution may be
                    // type-scoped via provider.ownerNamePath()/ownerBackendRolesPath(). A null
                    // type is not an error here: createNewSharingRecords records the id under
                    // MigrationStats#skippedNoType so the caller sees which docs were skipped.
                    ResourceProvider hitProvider = classifyDocType(rec, resourcePluginInfo, sourceIndex);
                    String type = hitProvider == null ? null : hitProvider.resourceType();

                    // 2) Resolve owner paths: prefer per-provider (per-type) paths, fall back to
                    // the request-level paths. When type is null we can't pick a per-type path,
                    // so we degrade to the request-level fallback (which may itself be null).
                    String effectiveUserNamePath = type != null ? typeToOwnerNamePath.getOrDefault(type, userNamePath) : userNamePath;
                    String effectiveBackendRolesPath = type != null
                        ? typeToOwnerBackendRolesPath.getOrDefault(type, backendRolesPath)
                        : backendRolesPath;

                    String username = effectiveUserNamePath == null ? null : rec.at(jsonPointer(effectiveUserNamePath)).asText(null);

                    List<String> backendRoles = new ArrayList<>();
                    if (effectiveBackendRolesPath != null) {
                        JsonNode backendRolesNode = rec.at(jsonPointer(effectiveBackendRolesPath));
                        if (backendRolesNode.isArray()) {
                            for (JsonNode br : backendRolesNode) {
                                backendRoles.add(br.asText());
                            }
                        }
                    }

                    // Extract parent ID if the provider declares a parentIdField
                    String parentId = null;
                    // Workspace IDs, if the provider declares a workspaces field (see extractWorkspaces).
                    Set<String> workspaces = Collections.emptySet();
                    if (hitProvider != null) {
                        String parentIdPath = inheritFrom != null ? inheritFrom.idPath()
                            : hitProvider.parentIdField() == null ? null
                            : hitProvider.parentIdField();
                        if (parentIdPath != null) {
                            parentId = rec.at(jsonPointer(parentIdPath)).asText(null);
                            if (parentId != null && parentId.isEmpty()) {
                                parentId = null;
                            }
                        }
                        String workspacesField = ResourcePluginInfo.declaredWorkspacesField(hitProvider);
                        if (workspacesField != null) {
                            workspaces = extractWorkspaces(rec, workspacesField);
                        }
                    }

                    results.add(
                        new SourceDoc(
                            id,
                            username,
                            backendRoles,
                            type,
                            parentId,
                            workspaces,
                            new ResourceVersion(hit.getSeqNo(), hit.getPrimaryTerm())
                        )
                    );
                }
                // 4) fetch next batch
                SearchScrollRequest scrollRequest = new SearchScrollRequest(scrollId).scroll(scroll);
                searchResponse = client.searchScroll(scrollRequest).actionGet();
                scrollId = searchResponse.getScrollId();
                String failure = failedShards(searchResponse, sourceIndex);
                if (failure != null) {
                    ClearScrollRequest clear = new ClearScrollRequest();
                    clear.addScrollId(scrollId);
                    client.clearScroll(clear).actionGet();
                    throw new IOException(failure);
                }
            }

            // 5) clear the scroll context to free resources
            ClearScrollRequest clear = new ClearScrollRequest();
            clear.addScrollId(scrollId);
            client.clearScroll(clear).actionGet();
            // fail fast if any classifiable type in the results has no resolvable access level.
            // Docs whose type couldn't be classified (type == null) are counted under
            // MigrationStats#skippedNoType downstream and don't need an access level.
            for (SourceDoc doc : results) {
                String type = doc.type();
                if (type == null) {
                    continue;
                }
                if (!typeToDefaultAccessLevel.containsKey(type) && resourcePluginInfo.getDefaultAccessLevel(type) == null) {
                    return ValidationResult.error(
                        RestStatus.BAD_REQUEST,
                        badRequestMessage(
                            "No default access level available for resource type ["
                                + type
                                + "]. Either mark a default in resource-access-levels.yml or supply default_access_level in the request."
                        )
                    );
                }
            }

            return ValidationResult.success(
                new ValidationResultArg(sourceIndex, defaultOwner, typeToDefaultAccessLevel, typeToGeneralAccessLevel, inheritFrom, results)
            );
        }
    }

    /**
     * Creates a sharing record for each source document and answers the migration statistics.
     * <p>
     * A child document with no owner of its own takes {@code created_by} and the tenant from its parent's record, as a
     * child written under a plugin subject does. Such children are migrated after every other document, and a child
     * whose parent is such a child in the same call is migrated in a later round, so each parent has its record first.
     * A child whose parent has no record falls back to the default owner.
     */
    private ValidationResult<MigrationStats> createNewSharingRecords(ValidationResultArg sourceInfo, Client client) throws IOException {
        if (sourceInfo.inheritFrom() != null) {
            for (SourceDoc doc : sourceInfo.sourceDocs) {
                String declaredParent = doc.type == null ? null : registeredParentType(resourcePluginInfo, doc.type);
                if (declaredParent != null) {
                    // The index listener adds the declared parent back, and the copied sharing would then outlive a revoke
                    return ValidationResult.error(
                        RestStatus.BAD_REQUEST,
                        badRequestMessage(
                            "inherit_from cannot be used for resource type ["
                                + doc.type
                                + "], which declares parent ["
                                + declaredParent
                                + "]"
                        )
                    );
                }
            }
        }
        MigrationCounters counters = new MigrationCounters();
        List<SourceDoc> withOwner = new ArrayList<>();
        List<SourceDoc> inheritingOwner = new ArrayList<>();
        for (SourceDoc doc : sourceInfo.sourceDocs) {
            (inheritsFromParent(doc, sourceInfo) ? inheritingOwner : withOwner).add(doc);
        }

        // A child of a parent that is not migrated yet would get the default owner for good, because a rerun does not
        // change an existing record
        String unmigratedParentIndex;
        try {
            unmigratedParentIndex = unmigratedParentIndex(
                inheritingOwner,
                type -> sourceInfo.parentTypeOf(type, resourcePluginInfo),
                resourcePluginInfo,
                sourceInfo.sourceIndex,
                index -> clusterService.state().metadata().hasIndex(ResourceSharingIndexHandler.getSharingIndex(index))
            );
        } catch (IllegalStateException e) {
            return ValidationResult.error(RestStatus.INTERNAL_SERVER_ERROR, payload(RestStatus.INTERNAL_SERVER_ERROR, e.getMessage()));
        }
        if (unmigratedParentIndex != null) {
            return ValidationResult.error(
                RestStatus.BAD_REQUEST,
                badRequestMessage(
                    "Migrate "
                        + unmigratedParentIndex
                        + " first: resources in "
                        + sourceInfo.sourceIndex
                        + " take their owner from its records"
                )
            );
        }

        migrateDocs(sourceInfo, withOwner, ParentRecords.NONE, counters);
        Function<String, String> parentTypeOf = type -> sourceInfo.parentTypeOf(type, resourcePluginInfo);
        for (List<SourceDoc> round : parentFirstRounds(inheritingOwner, parentTypeOf)) {
            migrateDocs(sourceInfo, round, fetchParentRecords(round, parentTypeOf, client), counters);
        }

        // Record writes force no refresh; one refresh at the end makes the records searchable when migrate answers
        try {
            sharingIndexHandler.refreshSharingIndex(sourceInfo.sourceIndex);
        } catch (Exception e) {
            // The records are written and a rerun skips them, so report the migration and leave the refresh to the schedule
            LOGGER.warn("Failed to refresh the sharing index of {} after migration", sourceInfo.sourceIndex, e);
        }

        String summary = String.format(
            "Migration complete. migrated %d; backfilledExisting %d; skippedNoType %s; skippedExisting %s; failed %d",
            counters.migrated.get(),
            counters.backfilledExisting.get(),
            counters.skippedNoType.size(),
            counters.skippedExisting.get(),
            counters.failed.get()
        );

        // A resource deleted since an earlier run leaves its marked record, which a new resource with its id would take
        Set<String> sourceIds = sourceInfo.sourceDocs.stream()
            .map(SourceDoc::resourceId)
            .filter(Objects::nonNull)
            .collect(Collectors.toSet());
        List<String> removedRecords = List.of();
        try {
            removedRecords = sharingIndexHandler.deleteProvisionalRecordsNotIn(sourceInfo.sourceIndex, sourceIds);
        } catch (Exception e) {
            // The records stay marked, so the next run deletes them; the records this call wrote are reported as usual
            LOGGER.warn("Failed to delete the provisional records of resources gone from {}", sourceInfo.sourceIndex, e);
        }

        return ValidationResult.success(
            new MigrationStats(
                summary,
                counters.resourcesWithDefaultOwner,
                counters.resourcesWithParentOwner,
                counters.existingWithoutGeneralAccess,
                counters.skippedNoType,
                counters.refreshedRecords,
                removedRecords,
                counters.unprotectedTypes
            )
        );
    }

    /**
     * Whether the document takes something from a parent's record: its sharing when the request names
     * {@code inherit_from}, else its owner when it has none of its own and its type declares a parent.
     */
    private boolean inheritsFromParent(SourceDoc doc, ValidationResultArg sourceInfo) {
        return doc.type != null
            && !doc.type.isEmpty()
            && doc.parentId != null
            && sourceInfo.parentTypeOf(doc.type, resourcePluginInfo) != null
            && (sourceInfo.inheritFrom() != null || !hasOwnOwner(doc));
    }

    private static boolean hasOwnOwner(SourceDoc doc) {
        return doc.username != null && !doc.username.isEmpty();
    }

    /**
     * The parent index of {@code docs} that is not {@code sourceIndex} and has no sharing records yet, or {@code null}.
     * Package-private for testability.
     *
     * @param hasSharingIndex whether a resource index has a sharing index
     * @throws IllegalStateException if a parent type has no registered index
     */
    static String unmigratedParentIndex(
        List<SourceDoc> docs,
        Function<String, String> parentTypeOf,
        ResourcePluginInfo resourcePluginInfo,
        String sourceIndex,
        Predicate<String> hasSharingIndex
    ) {
        for (String type : docs.stream().map(doc -> doc.type).collect(Collectors.toCollection(LinkedHashSet::new))) {
            String parentType = parentTypeOf.apply(type);
            String parentIndex = registeredIndex(resourcePluginInfo, parentType);
            if (parentIndex == null) {
                throw new IllegalStateException("Parent type [" + parentType + "] of resource type [" + type + "] has no registered index");
            }
            if (!parentIndex.equals(sourceIndex) && !hasSharingIndex.test(parentIndex)) {
                return parentIndex;
            }
        }
        return null;
    }

    /**
     * Splits {@code docs} into rounds so that a document whose parent is also in {@code docs} comes in a later round than
     * its parent. Documents in a parent cycle come in the last round. Package-private for testability.
     *
     * @param parentTypeOf the parent type of a resource type
     * @return the rounds, in the order to migrate them
     */
    static List<List<SourceDoc>> parentFirstRounds(List<SourceDoc> docs, Function<String, String> parentTypeOf) {
        Map<String, SourceDoc> waiting = new LinkedHashMap<>();
        for (SourceDoc doc : docs) {
            waiting.put(key(doc.type, doc.resourceId), doc);
        }
        List<List<SourceDoc>> rounds = new ArrayList<>();
        while (!waiting.isEmpty()) {
            List<SourceDoc> round = new ArrayList<>();
            for (SourceDoc doc : waiting.values()) {
                if (!waiting.containsKey(key(parentTypeOf.apply(doc.type), doc.parentId))) {
                    round.add(doc);
                }
            }
            if (round.isEmpty()) {
                round.addAll(waiting.values());
            }
            for (SourceDoc doc : round) {
                waiting.remove(key(doc.type, doc.resourceId));
            }
            rounds.add(round);
        }
        return rounds;
    }

    private static String key(String type, String id) {
        return type + "/" + id;
    }

    /**
     * The sharing records of the parents of some documents, keyed by parent type and then parent id, and the parents
     * that exist as documents but have no record yet.
     *
     * @param withoutRecord {@code type/id} of each parent document that has no sharing record
     */
    record ParentRecords(Map<String, Map<String, ResourceSharing>> records, Set<String> withoutRecord) {
        static final ParentRecords NONE = new ParentRecords(Map.of(), Set.of());

        ResourceSharing recordOf(String parentType, String parentId) {
            return records.getOrDefault(parentType, Collections.emptyMap()).get(parentId);
        }
    }

    /**
     * Reads the sharing records of the parents of {@code docs}. For a parent with no record it also reads whether the
     * parent document exists, so that a child of a parent that is not migrated yet can fail rather than take the
     * default owner for good.
     */
    private ParentRecords fetchParentRecords(List<SourceDoc> docs, Function<String, String> parentTypeOf, Client client)
        throws IOException {
        Map<String, Set<String>> parentIdsByType = new HashMap<>();
        for (SourceDoc doc : docs) {
            String parentType = parentTypeOf.apply(doc.type);
            parentIdsByType.computeIfAbsent(parentType, t -> new HashSet<>()).add(doc.parentId);
        }
        Map<String, Map<String, ResourceSharing>> parentRecords = new HashMap<>();
        Set<String> withoutRecord = new HashSet<>();
        for (Map.Entry<String, Set<String>> entry : parentIdsByType.entrySet()) {
            String parentIndex = registeredIndex(resourcePluginInfo, entry.getKey());
            Map<String, ResourceSharing> records = new HashMap<>();
            List<String> ids = new ArrayList<>(entry.getValue());
            for (int from = 0; from < ids.size(); from += PARENT_FETCH_BATCH_SIZE) {
                PlainActionFuture<Map<String, ResourceSharing>> future = new PlainActionFuture<>();
                sharingIndexHandler.fetchExistingSharingInfoForIds(
                    parentIndex,
                    ids.subList(from, Math.min(from + PARENT_FETCH_BATCH_SIZE, ids.size())),
                    future
                );
                try {
                    records.putAll(future.actionGet());
                } catch (Exception e) {
                    throw new IOException("Failed to read the sharing records of the parents in " + parentIndex, e);
                }
            }
            parentRecords.put(entry.getKey(), records);
            List<String> missing = ids.stream().filter(id -> !records.containsKey(id)).toList();
            for (String id : existingDocuments(parentIndex, missing, client, threadPool.getThreadContext())) {
                withoutRecord.add(key(entry.getKey(), id));
            }
        }
        return new ParentRecords(parentRecords, withoutRecord);
    }

    /** The ids of {@code ids} that exist as documents in {@code index}. Package-private for testability. */
    static Set<String> existingDocuments(String index, List<String> ids, Client client, ThreadContext threadContext) throws IOException {
        Set<String> existing = new HashSet<>();
        for (int from = 0; from < ids.size(); from += PARENT_FETCH_BATCH_SIZE) {
            MultiGetRequest request = new MultiGetRequest();
            for (String id : ids.subList(from, Math.min(from + PARENT_FETCH_BATCH_SIZE, ids.size()))) {
                request.add(new MultiGetRequest.Item(index, id).fetchSourceContext(FetchSourceContext.DO_NOT_FETCH_SOURCE));
            }
            MultiGetResponse response;
            // The parent index can be a system index
            try (ThreadContext.StoredContext ctx = threadContext.stashContext()) {
                response = client.multiGet(request).actionGet();
            } catch (Exception e) {
                throw new IOException("Failed to read the parent documents in " + index, e);
            }
            for (MultiGetItemResponse item : response.getResponses()) {
                if (item.isFailed()) {
                    throw new IOException("Failed to read the parent document [" + item.getId() + "] in " + index);
                }
                if (item.getResponse().isExists()) {
                    existing.add(item.getId());
                }
            }
        }
        return existing;
    }

    /**
     * Creates a sharing record for each of {@code docs} and waits until every write is done.
     *
     * @param parentRecords the parent records to take an owner from, keyed by parent type and then parent id
     */
    private void migrateDocs(ValidationResultArg sourceInfo, List<SourceDoc> docs, ParentRecords parentRecords, MigrationCounters counters)
        throws IOException {
        CountDownLatch migrationStatsLatch = new CountDownLatch(docs.size());

        for (SourceDoc doc : docs) {
            // 1) get resource ID
            String resourceId = doc.resourceId;
            if (resourceId == null) {
                counters.failed.getAndIncrement();
                migrationStatsLatch.countDown();
                continue;
            }

            // 2) skip if no type
            String type = doc.type;
            if (type == null || type.isEmpty()) {
                LOGGER.debug("Record without associated type, skipping entirely: {}", doc.resourceId);
                counters.skippedNoType.add(doc.resourceId);
                migrationStatsLatch.countDown();
                continue;
            }

            ResourceProvider provider = resourcePluginInfo.getRegisteredProvider(type);

            try {
                // 3) build CreatedBy, from the document, else from the parent's record, else the default owner
                CreatedBy createdBy;
                String tenant = null;
                String parentType = sourceInfo.parentTypeOf(type, resourcePluginInfo);
                ResourceSharing parentRecord = parentType == null ? null : parentRecords.recordOf(parentType, doc.parentId);
                boolean ownerFromParent = !hasOwnOwner(doc) && parentRecord != null;
                if (parentRecord == null && parentRecords.withoutRecord().contains(key(parentType, doc.parentId))) {
                    // A rerun skips an existing record, so a child written before its parent's record would keep the default
                    LOGGER.warn(
                        "Resource [{}] has parent [{}], which has no sharing record yet; migrate it first",
                        resourceId,
                        doc.parentId
                    );
                    counters.failed.getAndIncrement();
                    migrationStatsLatch.countDown();
                    continue;
                }
                if (hasOwnOwner(doc)) {
                    createdBy = new CreatedBy(doc.username);
                } else if (ownerFromParent) {
                    createdBy = parentRecord.getCreatedBy();
                    tenant = parentRecord.getTenant();
                } else {
                    LOGGER.debug(
                        "Record {} without associated user, creating a sharing entry with default owner: {}",
                        doc.resourceId,
                        sourceInfo.defaultOwnerName
                    );
                    createdBy = new CreatedBy(sourceInfo.defaultOwnerName);
                    counters.resourcesWithDefaultOwner.add(doc.resourceId);
                }

                // 4) build ShareWith
                List<String> backendRoles = doc.backendRoles;
                String generalAccess = sourceInfo.typeToGeneralAccessLevel.get(doc.type);
                Map<String, Recipients> recipientsByLevel = new HashMap<>();
                if (!backendRoles.isEmpty()) {
                    String accessLevel = Objects.requireNonNullElseGet(
                        sourceInfo.typeToDefaultAccessLevel.get(doc.type),
                        () -> resourcePluginInfo.getDefaultAccessLevel(doc.type)
                    );
                    recipientsByLevel.put(accessLevel, new Recipients(Map.of(Recipient.BACKEND_ROLES, new HashSet<>(backendRoles))));
                }
                ShareWith shareWith = recipientsByLevel.isEmpty() && generalAccess == null
                    ? null
                    : new ShareWith(recipientsByLevel, generalAccess);
                // inherit_from stores no parent link, so the parent's sharing is copied onto the record; a requested
                // general_access replaces the copied one
                if (sourceInfo.inheritFrom() != null && parentRecord != null && parentRecord.getShareWith() != null) {
                    ShareWith inherited = inheritedShareWith(
                        parentRecord.getShareWith(),
                        sourceInfo.inheritFrom().accessLevels(),
                        type,
                        resourcePluginInfo
                    );
                    shareWith = inherited.add(shareWith);
                }

                // 5) index the new record
                final Set<String> docWorkspaces = doc.workspaces;
                final long docSeqNo = doc.version.seqNo();
                // Build the ResourceSharing record, including parent hierarchy if the provider declares one
                ResourceSharing.Builder sharingBuilder = ResourceSharing.builder()
                    .resourceId(resourceId)
                    .createdBy(createdBy)
                    .tenant(tenant)
                    .shareWith(shareWith)
                    .resourceType(provider.resourceType());
                if (sourceInfo.inheritFrom() == null && doc.parentId != null && provider.parentType() != null) {
                    sharingBuilder.parentId(doc.parentId).parentType(provider.parentType());
                }
                // Carry the source doc's workspaces onto the record (used by the write-path fan-out).
                if (doc.workspaces != null && !doc.workspaces.isEmpty()) {
                    sharingBuilder.workspaces(doc.workspaces);
                }
                ResourceSharing sharingInfo = sharingBuilder.build();
                // Nothing keeps the record of a type that is not protected current, so migrate marks it and the next run
                // replaces it from the document
                final boolean provisional = !resourcePluginInfo.isProtectedType(provider.resourceType());
                if (provisional) {
                    counters.unprotectedTypes.add(provider.resourceType());
                }
                ActionListener<Boolean> existingRecordReconciled = ActionListener.wrap(changed -> {
                    if (Boolean.TRUE.equals(changed)) {
                        counters.backfilledExisting.getAndIncrement();
                    } else {
                        counters.skippedExisting.getAndIncrement();
                    }
                    migrationStatsLatch.countDown();
                }, e -> {
                    LOGGER.warn("Failed to reconcile the existing record [{}]: {}", resourceId, e.getMessage());
                    counters.failed.getAndIncrement();
                    migrationStatsLatch.countDown();
                });
                ActionListener<ResourceSharing> listener = ActionListener.wrap(entry -> {
                    if (entry != null) {
                        LOGGER.debug(
                            "Successfully migrated a resource sharing entry {} for resource {} within index {}",
                            entry,
                            resourceId,
                            sourceInfo.sourceIndex
                        );
                        counters.migrated.getAndIncrement();
                        if (ownerFromParent) {
                            counters.resourcesWithParentOwner.add(resourceId);
                        }
                        migrationStatsLatch.countDown();
                    } else {
                        // A record that an earlier run marked is replaced from the document. Any other existing record:
                        // reconcile its workspaces, then its parent, to match the source doc. They run one after the
                        // other so that they do not conflict on the record. The source doc's seq_no guards the
                        // workspaces, and the parent is read again from the document, so a concurrent live update is
                        // never overwritten by this migration.
                        sharingIndexHandler.replaceProvisionalRecord(
                            sourceInfo.sourceIndex,
                            sharingInfo,
                            doc.version,
                            provisional,
                            ActionListener.wrap(replaced -> {
                                if (replaced) {
                                    counters.refreshedRecords.add(resourceId);
                                    migrationStatsLatch.countDown();
                                    return;
                                }
                                // A record that exists keeps its sharing; a requested general_access is not applied to it
                                if (generalAccess != null) {
                                    counters.existingWithoutGeneralAccess.add(resourceId);
                                }
                                reconcileExistingRecord(sourceInfo, doc, provider, docWorkspaces, docSeqNo, existingRecordReconciled);
                            }, existingRecordReconciled::onFailure)
                        );
                    }
                }, e -> {
                    LOGGER.warn("Failed to migrate resource sharing info for [{}]: {}", resourceId, e.getMessage());
                    counters.failed.getAndIncrement();
                    migrationStatsLatch.countDown();
                });

                // The scroll read this version before the record is written, so the field write can start from it
                sharingIndexHandler.indexResourceSharing(sourceInfo.sourceIndex, sharingInfo, doc.version, provisional, listener);
            } catch (Exception e) {
                LOGGER.warn("Failed indexing sharing info for [{}]: {}", resourceId, e.getMessage());
                counters.failed.getAndIncrement();
                migrationStatsLatch.countDown();
            }
        }

        // wait for all records to be addressed
        try {
            migrationStatsLatch.await();
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while waiting for migration to finish", ie);
        }
    }

    /** Reconciles the workspaces, then the parent, of a record that exists and carries no provisional mark. */
    private void reconcileExistingRecord(
        ValidationResultArg sourceInfo,
        SourceDoc doc,
        ResourceProvider provider,
        Set<String> docWorkspaces,
        long docSeqNo,
        ActionListener<Boolean> existingRecordReconciled
    ) {
        String resourceId = doc.resourceId;
        sharingIndexHandler.reconcileWorkspaces(
            sourceInfo.sourceIndex,
            resourceId,
            docWorkspaces,
            docSeqNo,
            ActionListener.wrap(workspacesChanged -> {
                if (provider.parentType() == null) {
                    existingRecordReconciled.onResponse(workspacesChanged);
                    return;
                }
                sharingIndexHandler.reconcileParent(
                    sourceInfo.sourceIndex,
                    resourceId,
                    provider.parentIdField(),
                    provider.parentType(),
                    doc.parentId,
                    ActionListener.wrap(
                        parentChanged -> existingRecordReconciled.onResponse(workspacesChanged || parentChanged),
                        existingRecordReconciled::onFailure
                    )
                );
            }, existingRecordReconciled::onFailure)
        );
    }

    @Override
    protected EndpointValidator createEndpointValidator() {
        return new EndpointValidator() {
            @Override
            public Endpoint endpoint() {
                return endpoint;
            }

            @Override
            public RestApiAuthorizationEvaluator restApiAuthorizationEvaluator() {
                return securityApiDependencies.restApiAuthorizationEvaluator();
            }

            @Override
            public RequestContentValidator createRequestContentValidator(Object... params) {
                return RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
                    @Override
                    public Object[] params() {
                        return new Object[0];
                    }

                    @Override
                    public Settings settings() {
                        return securityApiDependencies.settings();
                    }

                    @Override
                    public Set<String> mandatoryKeys() {
                        return ImmutableSet.of("source_index", "username_path", "backend_roles_path", "default_owner");
                    }

                    @Override
                    public Map<String, RequestContentValidator.FieldConfiguration> allowedKeys() {
                        RequestContentValidator.FieldConfiguration typeToLevel = RequestContentValidator.FieldConfiguration.of(
                            RequestContentValidator.DataType.OBJECT,
                            (fieldName, value) -> {
                                if (value instanceof JsonNode node) {
                                    RequestContentValidator.validateNonEmptyValuesInAnObject(fieldName, node);
                                }
                            }
                        );
                        Set<String> allowedIndices = resourcePluginInfo.getResourceIndices();
                        RequestContentValidator.FieldValidator sourceIndexValidator = (fieldName, value) -> {
                            if (value instanceof String strValue) {
                                RequestContentValidator.validateFieldValueInSet(
                                    fieldName,
                                    strValue,
                                    RequestContentValidator.MAX_STRING_LENGTH,
                                    allowedIndices,
                                    "indices"
                                );
                            }
                        };

                        return ImmutableMap.<String, RequestContentValidator.FieldConfiguration>builder()
                            .put(
                                "source_index",
                                RequestContentValidator.FieldConfiguration.of(
                                    RequestContentValidator.DataType.STRING,
                                    RequestContentValidator.MAX_STRING_LENGTH,
                                    sourceIndexValidator
                                )
                            )
                            .put(
                                "username_path",
                                RequestContentValidator.FieldConfiguration.of(
                                    RequestContentValidator.DataType.STRING,
                                    RequestContentValidator.MAX_STRING_LENGTH,
                                    RequestContentValidator.PATH_VALIDATOR
                                )
                            )
                            .put(
                                "backend_roles_path",
                                RequestContentValidator.FieldConfiguration.of(
                                    RequestContentValidator.DataType.STRING,
                                    RequestContentValidator.MAX_STRING_LENGTH,
                                    RequestContentValidator.PATH_VALIDATOR
                                )
                            )
                            .put(
                                "default_owner",
                                RequestContentValidator.FieldConfiguration.of(
                                    RequestContentValidator.DataType.STRING,
                                    RequestContentValidator.MAX_STRING_LENGTH,
                                    RequestContentValidator.principalValidator(false)
                                )
                            )
                            .put("inherit_from", RequestContentValidator.FieldConfiguration.of(RequestContentValidator.DataType.OBJECT))
                            .put("query", RequestContentValidator.FieldConfiguration.opaqueObject())
                            .put("general_access", typeToLevel)
                            .put("default_access_level", typeToLevel)
                            .build();
                    }
                });
            }
        };
    }

    /**
     * Checks that each type is protected and that each access level is one of the type's levels.
     *
     * @param typeToAccessLevel the access level to migrate each type with
     * @return a 400 for the first type or level that is not valid, or {@code null} when all are valid
     */
    private ValidationResult<ValidationResultArg> validateAccessLevels(Map<String, String> typeToAccessLevel) {
        for (Map.Entry<String, String> entry : typeToAccessLevel.entrySet()) {
            String type = entry.getKey();
            String accessLevel = entry.getValue();

            // A registered type can be migrated before it is protected, so its resources have records when protection starts
            if (resourcePluginInfo.getRegisteredProvider(type) == null) {
                String message = String.format("resource_type be one of: %s", resourcePluginInfo.registeredTypes());
                return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage(message));
            }

            Set<String> accessLevels = resourcePluginInfo.flattenedForType(type).actionGroups();
            try {
                RequestContentValidator.validateValueInSet(
                    "access_level",
                    accessLevel,
                    RequestContentValidator.MAX_STRING_LENGTH,
                    accessLevels
                );
            } catch (Exception e) {
                return ValidationResult.error(
                    RestStatus.BAD_REQUEST,
                    badRequestMessage(
                        "Invalid access level "
                            + accessLevel
                            + " for resource type ["
                            + type
                            + "]. Allowed: "
                            + String.join(", ", accessLevels)
                    )
                );
            }
        }
        return null;
    }

    /**
     * The parent type that a registered {@code type} declares, protected or not, or {@code null}. Package-private for
     * testability.
     */
    static String registeredParentType(ResourcePluginInfo resourcePluginInfo, String type) {
        ResourceProvider provider = resourcePluginInfo.getRegisteredProvider(type);
        return provider == null ? null : provider.parentType();
    }

    /** The index of a registered {@code type}, protected or not, or {@code null} when the type is not registered. */
    private static String registeredIndex(ResourcePluginInfo resourcePluginInfo, String type) {
        ResourceProvider provider = resourcePluginInfo.getRegisteredProvider(type);
        return provider == null ? null : provider.resourceIndexName();
    }

    /**
     * The first of {@code types} that is not stored in {@code sourceIndex}, or {@code null}. Package-private for
     * testability.
     */
    static String typeOutsideIndex(Set<String> types, ResourcePluginInfo resourcePluginInfo, String sourceIndex) {
        for (String type : types) {
            if (!sourceIndex.equals(registeredIndex(resourcePluginInfo, type))) {
                return type;
            }
        }
        return null;
    }

    /**
     * Parses the {@code query} of a migrate request. The scroll runs as the plugin, so only query types that read nothing
     * but the scrolled documents are accepted. Package-private for testability.
     *
     * @param queryString one query DSL object as JSON
     * @return the query that selects the documents to migrate
     * @throws IllegalArgumentException if the string holds no query, more than one, or a type that is not accepted
     */
    static QueryBuilder parseDocumentFilter(NamedXContentRegistry xContentRegistry, String queryString) throws IOException {
        QueryBuilder query = DocumentPrivileges.parseQuery(xContentRegistry, queryString);
        QueryBuilder notAccepted = QueryBuilderTraverser.find(
            query,
            q -> !DOCUMENT_FILTER_TYPES.contains(q.getClass()) || (q instanceof TermsQueryBuilder terms && terms.termsLookup() != null)
        );
        if (notAccepted != null) {
            throw new IllegalArgumentException(
                "the query type ["
                    + notAccepted.getName()
                    + "] is not accepted; use bool, constant_score, term, terms, exists, ids or match_all"
            );
        }
        return query;
    }

    /**
     * The error for a scroll page that read only some shards, or {@code null}. A scroll page fails only when every shard
     * fails, so a page with some failed shards has documents missing. Package-private for testability.
     */
    static String failedShards(SearchResponse page, String sourceIndex) {
        return page.getFailedShards() > 0
            ? "Migration stopped: " + page.getFailedShards() + " shards failed while reading " + sourceIndex
            : null;
    }

    /** The type-to-access-level map in {@code body} at {@code key}, or an empty map when it is absent. */
    private static Map<String, String> typeToLevel(JsonNode body, String key) {
        JsonNode node = body.get(key);
        return node == null || node.isNull() ? Collections.emptyMap() : Utils.toMapOfStrings(node);
    }

    /**
     * Convert a caller-supplied path expression (either dot-notation or JSON pointer) to a
     * JSON pointer suitable for {@link JsonNode#at(String)}. Package-private for testability.
     */
    static String jsonPointer(String path) {
        return path.startsWith("/") ? path : ("/" + path.replace(".", "/"));
    }

    /**
     * Reads workspace IDs from a source document at {@code workspacesField} (a JSON array, or a single string).
     * Blank ids are ignored. Package-private for testability.
     *
     * @param rec             the parsed source document
     * @param workspacesField the provider-declared field path (dot-notation or JSON pointer)
     * @return the workspace IDs, or empty if the field is absent/empty
     */
    static Set<String> extractWorkspaces(JsonNode rec, String workspacesField) {
        if (workspacesField == null || workspacesField.isBlank()) {
            return Collections.emptySet();
        }
        JsonNode wsNode = rec.at(jsonPointer(workspacesField));
        Set<String> workspaces = new HashSet<>();
        if (wsNode.isArray()) {
            for (JsonNode ws : wsNode) {
                addIfPresent(workspaces, ws.asText(null));
            }
        } else if (wsNode.isTextual()) {
            addIfPresent(workspaces, wsNode.asText(null));
        }
        return workspaces;
    }

    private static void addIfPresent(Set<String> set, String value) {
        if (value != null && !value.isEmpty()) {
            set.add(value);
        }
    }

    /**
     * The provider of the type to migrate a document as, or {@code null} to skip it. The types on one index are protected
     * together, so every type the resolver recognises is migrated; {@code default_access_level} only overrides the
     * access level a type is migrated with. Package-private for testability.
     */
    static ResourceProvider classifyDocType(JsonNode rec, ResourcePluginInfo resourcePluginInfo, String sourceIndex) {
        return resourcePluginInfo.resolveRegisteredProvider(sourceIndex, field -> rec.at(jsonPointer(field)).asText(null));
    }

    record SourceDoc(String resourceId, String username, List<String> backendRoles, String type, String parentId, Set<String> workspaces,
        ResourceVersion version) {
    }

    record ValidationResultArg(String sourceIndex, String defaultOwnerName, Map<String, String> typeToDefaultAccessLevel, Map<
        String,
        String> typeToGeneralAccessLevel, InheritFrom inheritFrom, List<SourceDoc> sourceDocs) {
        /** The type of the record that a document of {@code type} takes its owner from, or {@code null}. */
        String parentTypeOf(String type, ResourcePluginInfo resourcePluginInfo) {
            return inheritFrom != null ? inheritFrom.resourceType() : registeredParentType(resourcePluginInfo, type);
        }
    }

    /**
     * The {@code inherit_from} request field: each document takes its owner, its tenant and its sharing from the record
     * of the {@code resourceType} resource whose id is at {@code idPath}. No parent link is stored.
     *
     * @param accessLevels maps an access level of {@code resourceType} to one of the document's type; an unmapped level
     *                     keeps its name
     */
    record InheritFrom(String resourceType, String idPath, Map<String, String> accessLevels) {

        /** Parses the field, or answers {@code null} when the request has none. */
        static InheritFrom parse(JsonNode node, ResourcePluginInfo resourcePluginInfo) {
            if (node == null || node.isNull()) {
                return null;
            }
            String resourceType = node.path("resource_type").asText("");
            String idPath = node.path("id_path").asText("");
            if (resourceType.isEmpty() || idPath.isEmpty()) {
                throw new IllegalArgumentException("inherit_from needs resource_type and id_path");
            }
            // Not only protected types: a source type is migrated before protection starts, so its resources have records first
            if (registeredIndex(resourcePluginInfo, resourceType) == null) {
                throw new IllegalArgumentException("inherit_from: resource type [" + resourceType + "] is not registered");
            }
            node.properties().forEach(field -> {
                if (!Set.of("resource_type", "id_path", "access_levels").contains(field.getKey())) {
                    throw new IllegalArgumentException("inherit_from: unknown field [" + field.getKey() + "]");
                }
            });
            JsonNode levels = node.get("access_levels");
            if (levels == null || levels.isNull()) {
                return new InheritFrom(resourceType, idPath, Map.of());
            }
            boolean levelNames = levels.isObject() && levels.properties().stream().allMatch(level -> level.getValue().isString());
            if (!levelNames) {
                throw new IllegalArgumentException("inherit_from.access_levels must map access level names to access level names");
            }
            return new InheritFrom(resourceType, idPath, Utils.toMapOfStrings(levels));
        }
    }

    /**
     * The sharing that a document of {@code childType} takes from its parent's record, with each access level mapped
     * to one of {@code childType}. Package-private for testability.
     *
     * @throws IllegalArgumentException if a level has no counterpart for {@code childType}, or general access would
     *                                  include share permission
     */
    static ShareWith inheritedShareWith(
        ShareWith parent,
        Map<String, String> levelMap,
        String childType,
        ResourcePluginInfo resourcePluginInfo
    ) {
        Set<String> childLevels = resourcePluginInfo.flattenedForType(childType).actionGroups();
        Map<String, Recipients> sharingInfo = new HashMap<>();
        for (Map.Entry<String, Recipients> entry : parent.getSharingInfo().entrySet()) {
            // A revoke can leave a level with no recipients; it grants nothing, so it needs no counterpart
            if (entry.getValue().getRecipients().values().stream().allMatch(Set::isEmpty)) {
                continue;
            }
            String level = mappedLevel(entry.getKey(), levelMap, childType, childLevels);
            Map<Recipient, Set<String>> recipients = new HashMap<>();
            entry.getValue().getRecipients().forEach((recipient, names) -> recipients.put(recipient, new HashSet<>(names)));
            sharingInfo.merge(level, new Recipients(recipients), (merged, next) -> {
                merged.share(next);
                return merged;
            });
        }
        String generalAccess = null;
        if (parent.getGeneralAccess() != null) {
            generalAccess = mappedLevel(parent.getGeneralAccess(), levelMap, childType, childLevels);
            if (resourcePluginInfo.flattenedForType(childType).resolve(Set.of(generalAccess)).contains(ShareAction.NAME)) {
                throw new IllegalArgumentException(
                    "general_access level [" + generalAccess + "] of resource type [" + childType + "] includes share permission"
                );
            }
        }
        return new ShareWith(sharingInfo, generalAccess);
    }

    private static String mappedLevel(String level, Map<String, String> levelMap, String childType, Set<String> childLevels) {
        String mapped = levelMap.getOrDefault(level, level);
        if (!childLevels.contains(mapped)) {
            throw new IllegalArgumentException(
                "access level ["
                    + level
                    + "] has no counterpart for resource type ["
                    + childType
                    + "]; map it in inherit_from.access_levels"
            );
        }
        return mapped;
    }

    /** The counts of one migration, shared by its phases and written from listeners. */
    private static final class MigrationCounters {
        final AtomicInteger migrated = new AtomicInteger();
        final AtomicInteger skippedExisting = new AtomicInteger();
        final AtomicInteger backfilledExisting = new AtomicInteger();
        final AtomicInteger failed = new AtomicInteger();
        final Set<String> skippedNoType = ConcurrentHashMap.newKeySet();
        final Set<String> resourcesWithDefaultOwner = ConcurrentHashMap.newKeySet();
        final Set<String> resourcesWithParentOwner = ConcurrentHashMap.newKeySet();
        final Set<String> refreshedRecords = ConcurrentHashMap.newKeySet();
        final Set<String> unprotectedTypes = ConcurrentHashMap.newKeySet();
        final Set<String> existingWithoutGeneralAccess = ConcurrentHashMap.newKeySet();
    }

    /**
     * The result of a migrate call.
     *
     * @param existingWithoutGeneralAccess resources whose record existed, so a requested general_access was not applied
     * @param refreshedRecords             marked records replaced from their document
     * @param removedRecords               marked records deleted because their resource is gone
     * @param unprotectedTypes             types migrated while not protected; nothing keeps their records current until
     *                                     they are protected and migrate runs again
     */
    record MigrationStats(String summary, Set<String> resourcesWithDefaultOwner, Set<String> resourcesWithParentOwner, Set<
        String> existingWithoutGeneralAccess, Set<String> skippedResourcesWitNoType, Set<String> refreshedRecords, List<
            String> removedRecords, Set<String> unprotectedTypes) implements ToXContentObject {

        @Override
        public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
            builder.startObject();
            builder.field("summary", summary);
            builder.field("resourcesWithDefaultOwner", resourcesWithDefaultOwner.toArray(new String[0]));
            builder.field("resourcesWithParentOwner", resourcesWithParentOwner.toArray(new String[0]));
            builder.field("existingWithoutGeneralAccess", existingWithoutGeneralAccess.toArray(new String[0]));
            builder.array("skippedResources", skippedResourcesWitNoType.toArray(new String[0]));
            builder.array("refreshedRecords", refreshedRecords.toArray(new String[0]));
            builder.array("removedRecords", removedRecords.toArray(new String[0]));
            builder.array("unprotectedTypes", unprotectedTypes.toArray(new String[0]));
            builder.endObject();
            return builder;
        }
    }
}
