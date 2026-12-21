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

package org.opensearch.security.configuration;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.lucene.search.BooleanClause;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.admin.cluster.shards.ClusterSearchShardsRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.search.MultiSearchRequest;
import org.opensearch.action.search.SearchContextId;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchScrollAction;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.OptionallyResolvedIndices;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.document.DocumentField;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.util.concurrent.ThreadContext.StoredContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexService;
import org.opensearch.index.get.GetResult;
import org.opensearch.index.mapper.MapperService;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.ConstantScoreQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.index.seqno.SequenceNumbers;
import org.opensearch.indices.IndicesService;
import org.opensearch.script.mustache.MultiSearchTemplateAction;
import org.opensearch.script.mustache.SearchTemplateAction;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.PointInTimeBuilder;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.internal.AliasFilter;
import org.opensearch.search.internal.VisibleSubsetQueryBuilder;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.privileges.dlsfls.IndexToRuleMap;
import org.opensearch.security.queries.QueryBuilderTraverser;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.util.ParentChildrenQueryDetector;
import org.opensearch.transport.client.Client;

public class DlsFilterLevelActionHandler {
    private static final Logger log = LogManager.getLogger(DlsFilterLevelActionHandler.class);
    private static final String HYBRID_QUERY_NAME = "hybrid";
    /** The alias scoring mode that declares the alias filter as the population for relevance statistics. */
    // A string, not the core enum constant: a core without filtered_stats aliases must still compile this class.
    static final String FILTERED_STATS_SCORING_MODE = "filtered_stats";

    /** Whether a filter-level DLS search may declare its DLS query as the population for its relevance statistics. */
    enum VisibleSubsetStatistics {
        /** The setting is off. */
        OFF,
        /** The setting is on, but core cannot read the declaration. */
        CORE_FEATURE_OFF,
        /** The setting is on. */
        ON
    }

    /** Query shape and reader protection are independent: term lookup requires filter-level completion. */
    enum QueryHandling {
        FILTER_LEVEL(false, ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE),
        HYBRID_FILTER_LEVEL(true, ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE),
        HYBRID_WITH_READER_DLS(true, ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED);

        final boolean injectIntoHybrid;
        final String completionHeader;

        QueryHandling(boolean injectIntoHybrid, String completionHeader) {
            this.injectIntoHybrid = injectIntoHybrid;
            this.completionHeader = completionHeader;
        }
    }

    public static boolean handle(
        PrivilegesEvaluationContext context,
        IndexToRuleMap<DlsRestriction> dlsRestrictionMap,
        ActionListener<?> listener,
        Client nodeClient,
        ClusterService clusterService,
        IndicesService indicesService,
        ThreadContext threadContext,
        QueryHandling queryHandling
    ) {
        return handle(
            context,
            dlsRestrictionMap,
            listener,
            nodeClient,
            clusterService,
            indicesService,
            threadContext,
            queryHandling,
            VisibleSubsetStatistics.OFF,
            null
        );
    }

    /**
     * As {@link #handle(PrivilegesEvaluationContext, IndexToRuleMap, ActionListener, Client, ClusterService, IndicesService,
     * ThreadContext, QueryHandling)}, and declares the DLS query of a search as the population for its relevance statistics
     * when the search allows it.
     *
     * @param visibleSubsetStatistics the state of the visible subset statistics setting
     * @param namedWriteableRegistry reads the point-in-time id of a search; not read when the setting is off
     * @return false when the request was dispatched again or failed
     */
    static boolean handle(
        PrivilegesEvaluationContext context,
        IndexToRuleMap<DlsRestriction> dlsRestrictionMap,
        ActionListener<?> listener,
        Client nodeClient,
        ClusterService clusterService,
        IndicesService indicesService,
        ThreadContext threadContext,
        QueryHandling queryHandling,
        VisibleSubsetStatistics visibleSubsetStatistics,
        NamedWriteableRegistry namedWriteableRegistry
    ) {

        if (threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE) != null
            || threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED) != null) {
            return true;
        }

        String action = context.getAction();
        ActionRequest request = context.getRequest();

        if (action.startsWith("cluster:")
            || action.startsWith("indices:admin/template/")
            || action.startsWith("indices:admin/index_template/")) {
            return true;
        }

        if (action.startsWith(SearchScrollAction.NAME)) {
            return true;
        }

        if (action.equals(SearchTemplateAction.NAME) || action.equals(MultiSearchTemplateAction.NAME)) {
            // Let it pass; DLS will be handled on a lower level
            return true;
        }

        if (request instanceof MultiSearchRequest) {
            // Let it pass; DLS will be handled on a lower level
            return true;
        }

        if (queryHandling != QueryHandling.HYBRID_WITH_READER_DLS
            && request instanceof SearchRequest searchRequest
            && SuggestionUtils.containsSuggestion(searchRequest)) {
            listener.onFailure(
                new OpenSearchSecurityException(
                    "Suggestions are not supported when document-level security is applied at filter level",
                    RestStatus.FORBIDDEN
                )
            );
            return false;
        }

        return new DlsFilterLevelActionHandler(
            context,
            dlsRestrictionMap,
            new ContextPreservingActionListener<>(threadContext.newRestorableContext(true), listener),
            nodeClient,
            clusterService,
            indicesService,
            threadContext,
            queryHandling,
            visibleSubsetStatistics,
            namedWriteableRegistry
        ).handle();
    }

    private final String action;
    private final ActionRequest request;
    private final ActionListener<?> listener;
    private final IndexToRuleMap<DlsRestriction> dlsRestrictionMap;
    private final OptionallyResolvedIndices resolved;
    private final boolean requiresIndexScoping;
    private final Client nodeClient;
    private final ClusterService clusterService;
    private final IndicesService indicesService;
    private final ThreadContext threadContext;
    private final QueryHandling queryHandling;
    private final VisibleSubsetStatistics visibleSubsetStatistics;
    private final NamedWriteableRegistry namedWriteableRegistry;

    DlsFilterLevelActionHandler(
        PrivilegesEvaluationContext context,
        IndexToRuleMap<DlsRestriction> dlsRestrictionMap,
        ActionListener<?> listener,
        Client nodeClient,
        ClusterService clusterService,
        IndicesService indicesService,
        ThreadContext threadContext,
        QueryHandling queryHandling,
        VisibleSubsetStatistics visibleSubsetStatistics,
        NamedWriteableRegistry namedWriteableRegistry
    ) {
        this.action = context.getAction();
        this.request = context.getRequest();
        this.listener = listener;
        this.dlsRestrictionMap = dlsRestrictionMap;
        this.resolved = context.getResolvedIndices();
        this.nodeClient = nodeClient;
        this.clusterService = clusterService;
        this.indicesService = indicesService;
        this.threadContext = threadContext;
        this.queryHandling = queryHandling;
        this.visibleSubsetStatistics = visibleSubsetStatistics;
        this.namedWriteableRegistry = namedWriteableRegistry;

        this.requiresIndexScoping = resolved instanceof ResolvedIndices resolvedIndices
            ? resolvedIndices.local().names().size() != 1
            : true;
    }

    private boolean handle() {

        // Snapshot the outer context without clearing the current one. The internal header added below remains active
        // while nodeClient dispatches the child request and is propagated to local search work; closing the stored
        // context restores the caller's headers.
        try (StoredContext ignored = threadContext.newStoredContext(true)) {

            threadContext.putHeader(queryHandling.completionHeader, "true");

            final DlsFilter filter;
            try {
                filter = buildDlsFilter(null);
                if (filter == null) {
                    return true;
                }

                if (log.isDebugEnabled()) {
                    // Do not log the request or query builder: either can contain sensitive request or DLS rule data.
                    log.debug(
                        "Created filter-level DLS query for request type {}; index scoping required: {}",
                        request.getClass().getSimpleName(),
                        requiresIndexScoping
                    );
                }

            } catch (Exception e) {
                log.error("Unable to handle filter level DLS", e);
                listener.onFailure(new OpenSearchSecurityException("Unable to handle filter level DLS", e));
                return false;
            }

            if (request instanceof SearchRequest) {
                return handle((SearchRequest) request, filter);
            } else if (request instanceof GetRequest) {
                return handle((GetRequest) request, filter);
            } else if (request instanceof MultiGetRequest) {
                return handle((MultiGetRequest) request, filter);
            } else if (request instanceof ClusterSearchShardsRequest) {
                return handle((ClusterSearchShardsRequest) request);
            } else {
                log.error("Unsupported request type for filter level DLS: " + request);
                listener.onFailure(
                    new OpenSearchSecurityException(
                        "Unsupported request type for filter level DLS: " + action + "; " + request.getClass().getName()
                    )
                );
                return false;
            }
        }
    }

    private boolean handle(SearchRequest searchRequest, DlsFilter filter) {
        // Core resolves terms lookups when it rewrites the search. Pass the grant through the search's
        // context so the lookup requests issued during that rewrite can use it.
        filter.lookupDocuments().applyTo(threadContext);

        String localClusterAlias = searchRequest.getLocalClusterAlias();

        if (localClusterAlias != null) {
            try {
                DlsFilter scopedFilter = buildDlsFilter(localClusterAlias);
                if (scopedFilter != null) {
                    filter = scopedFilter;
                }
            } catch (Exception e) {
                log.error("Unable to handle filter level DLS", e);
                listener.onFailure(new OpenSearchSecurityException("Unable to handle filter level DLS", e));
                return false;
            }
        }

        SearchSourceBuilder searchSource = getOrCreateSearchSource(searchRequest);
        QueryBuilder query = searchSource.query();
        if (query != null) {
            if (ParentChildrenQueryDetector.hasParentOrChildQuery(query)) {
                listener.onFailure(new OpenSearchSecurityException("Unable to handle filter level DLS for parent or child queries"));
                return false;
            }
        }

        BoolQueryBuilder dlsQuery = filter.query();
        if (canDeclareVisibleSubset(searchRequest, localClusterAlias, query)) {
            // Only the DLS query goes in the marker. As a FILTER clause it also stops adding to the score.
            dlsQuery = QueryBuilders.boolQuery().filter(new VisibleSubsetQueryBuilder(dlsQuery));
            if (query == null) {
                searchSource.query(QueryBuilders.matchAllQuery());
            }
        }

        if (!tryApplyFilterLevelDls(searchSource, dlsQuery, queryHandling.injectIntoHybrid, listener)) {
            return false;
        }

        nodeClient.search(searchRequest, new ActionListener<SearchResponse>() {
            @Override
            public void onResponse(SearchResponse response) {
                try {
                    @SuppressWarnings("unchecked")
                    ActionListener<SearchResponse> searchListener = (ActionListener<SearchResponse>) listener;

                    searchListener.onResponse(response);
                } catch (Exception e) {
                    listener.onFailure(e);
                }
            }

            @Override
            public void onFailure(Exception e) {
                listener.onFailure(e);
            }
        });

        return false;
    }

    /**
     * Whether to declare the DLS query of this search as the population for its relevance statistics. A search across
     * clusters keeps whole-shard statistics on every cluster, as do hybrid queries. A search through a
     * {@code filtered_stats} alias, or of a point in time created through one, keeps the statistics of the alias filter,
     * and whole-shard statistics on its other indices, because all shards of a search share one query.
     *
     * @param searchRequest the search
     * @param localClusterAlias the alias of this cluster when it runs the search for another cluster's coordinator
     * @param query the query of the search
     */
    private boolean canDeclareVisibleSubset(SearchRequest searchRequest, String localClusterAlias, QueryBuilder query) {
        if (visibleSubsetStatistics == VisibleSubsetStatistics.OFF) {
            return false;
        }
        String skipReason = visibleSubsetSkipReason(searchRequest.pointInTimeBuilder(), localClusterAlias, query);
        if (skipReason != null) {
            log.debug("Keeping whole-shard relevance statistics for a filter-level DLS search: {}", skipReason);
            return false;
        }
        return true;
    }

    /** Why the search cannot declare its DLS query as the population for its relevance statistics, or null if it can. */
    private String visibleSubsetSkipReason(PointInTimeBuilder pointInTime, String localClusterAlias, QueryBuilder query) {
        if (visibleSubsetStatistics == VisibleSubsetStatistics.CORE_FEATURE_OFF) {
            return "the core feature is not enabled";
        }
        if (localClusterAlias != null) {
            return "a remote cluster runs the search";
        }
        if (!DlsFlsValveImpl.isLocalOnlyRequest(resolved)) {
            return "the search reads remote indices";
        }
        if (isHybridQuery(query)) {
            return "the search has a hybrid query";
        }
        if (pointInTime != null) {
            // The resolved indices of a point-in-time search are concrete, so read its alias filters from the id.
            try {
                return pointInTimeHasFilteredStatsAlias(namedWriteableRegistry, pointInTime.getId())
                    ? "the point in time is on a filtered_stats alias"
                    : null;
            } catch (RuntimeException e) {
                // Core reads the same id when it runs the search and reports the error.
                return "the point-in-time id cannot be read";
            }
        }
        return targetsFilteredStatsAlias(((ResolvedIndices) resolved).local(), clusterService.state())
            ? "the search reaches an index through a filtered_stats alias"
            : null;
    }

    /**
     * Whether the point in time has an alias filter with the {@code filtered_stats} scoring mode. Core declares that
     * filter on each shard that a search of the point in time reads through the alias.
     *
     * @throws RuntimeException if the id cannot be read
     */
    static boolean pointInTimeHasFilteredStatsAlias(NamedWriteableRegistry namedWriteableRegistry, String pointInTimeId) {
        for (AliasFilter aliasFilter : SearchContextId.decode(namedWriteableRegistry, pointInTimeId).aliasFilter().values()) {
            if (aliasFilter.getQueryBuilder() != null && FILTERED_STATS_SCORING_MODE.equals(aliasFilter.getScoringMode().value())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the search reaches an index through a filtering alias with the {@code filtered_stats} scoring mode. Core
     * declares the filter of such an alias as the subset of the shard and accepts one declaration per search, so DLS
     * does not add a second. A search that names the index itself has no alias filter on that index.
     */
    static boolean targetsFilteredStatsAlias(ResolvedIndices.Local local, ClusterState state) {
        Set<String> names = local.names();
        for (String index : local.namesOfIndices(state)) {
            IndexMetadata indexMetadata = state.metadata().index(index);
            if (indexMetadata == null || names.contains(index)) {
                continue;
            }
            for (AliasMetadata alias : indexMetadata.getAliases().values()) {
                if (names.contains(alias.alias()) && alias.filteringRequired() && FILTERED_STATS_SCORING_MODE.equals(alias.scoringMode())) {
                    return true;
                }
            }
        }
        return false;
    }

    static SearchSourceBuilder getOrCreateSearchSource(SearchRequest searchRequest) {
        SearchSourceBuilder searchSource = searchRequest.source();
        if (searchSource == null) {
            // A source-less search is an implicit match-all. Materialize its source so filter-level DLS can replace that
            // implicit query with the DLS restriction while retaining SearchSourceBuilder's normal defaults.
            searchSource = SearchSourceBuilder.searchSource();
            searchRequest.source(searchSource);
        }
        return searchSource;
    }

    /**
     * Applies the filter level DLS query. When {@code applyDlsFilterToHybridQuery} is true, hybrid queries remain top-level
     * and their filter method propagates the DLS restriction to every subquery. The execution strategy independently
     * determines whether reader-level DLS remains active; term lookup uses filter-level completion.
     * @param searchSource
     * @param filterLevelQueryBuilder
     * @param applyDlsFilterToHybridQuery whether to push the DLS filter into a top-level hybrid query
     */
    static void applyFilterLevelDls(
        SearchSourceBuilder searchSource,
        BoolQueryBuilder filterLevelQueryBuilder,
        boolean applyDlsFilterToHybridQuery
    ) {
        QueryBuilder query = searchSource.query();
        if (query == null) {
            // No query set, apply filter level DLS query directly
            searchSource.query(filterLevelQueryBuilder);
        } else if (applyDlsFilterToHybridQuery && isHybridQuery(query)) {
            if (ParentChildrenQueryDetector.hasParentOrChildQuery(query)) {
                throw new OpenSearchSecurityException("Unable to handle filter level DLS for hybrid queries with parent or child clauses");
            }
            List<QueryBuilder> originalSubqueries = directSubqueries(query);
            if (originalSubqueries.isEmpty()) {
                throw new OpenSearchSecurityException("Hybrid query does not expose subqueries for DLS verification");
            }
            List<OriginalSubqueryState> originalSubqueryStates = snapshotOriginalSubqueries(originalSubqueries);
            Set<BoolQueryBuilder> boolQueriesWithImplicitMinimumShouldMatch = findBoolQueriesWithImplicitMinimumShouldMatch(
                originalSubqueryStates
            );
            // Hybrid queries must remain top-level, so apply filter level DLS query directly
            QueryBuilder filteredHybridQuery = query.filter(filterLevelQueryBuilder);
            if (filteredHybridQuery == null) {
                throw new OpenSearchSecurityException("Hybrid query returned no query after applying the DLS filter");
            }
            if (!isHybridQuery(filteredHybridQuery)) {
                throw new OpenSearchSecurityException("Hybrid query was not preserved after applying the DLS filter");
            }
            preserveImplicitMinimumShouldMatch(boolQueriesWithImplicitMinimumShouldMatch, filterLevelQueryBuilder);
            if (!isDlsFilterAppliedToEverySubquery(filteredHybridQuery, filterLevelQueryBuilder, originalSubqueryStates)) {
                throw new OpenSearchSecurityException("Hybrid query did not apply the DLS filter to every subquery");
            }
            searchSource.query(filteredHybridQuery);
        } else {
            // Wrap the query in a bool query and apply filter level DLS query to it
            filterLevelQueryBuilder.must(query);
            searchSource.query(filterLevelQueryBuilder);
        }
    }

    static boolean tryApplyFilterLevelDls(
        SearchSourceBuilder searchSource,
        BoolQueryBuilder filterLevelQueryBuilder,
        boolean applyDlsFilterToHybridQuery,
        ActionListener<?> listener
    ) {
        try {
            applyFilterLevelDls(searchSource, filterLevelQueryBuilder, applyDlsFilterToHybridQuery);
            return true;
        } catch (Exception e) {
            log.error("Unable to apply filter-level DLS", e);
            listener.onFailure(
                e instanceof OpenSearchSecurityException ? e : new OpenSearchSecurityException("Unable to apply filter-level DLS", e)
            );
            return false;
        }
    }

    /**
     * Neural Search is an optional plugin, so Security identifies its hybrid query through the public query type name
     * instead of depending on its query builder class. A query builder registered as {@code hybrid} must expose every
     * execution branch through {@link QueryBuilder#visit(QueryBuilderVisitor)}, and a branch which stores a filter must
     * expose that filter as a direct {@link BooleanClause.Occur#FILTER} child. Security relies on
     * {@link QueryBuilder#filter(QueryBuilder)} to preserve query semantics, pairs every filtered branch with one
     * original branch, and verifies that the exact supplied DLS query was stored. Builders which return filtered copies
     * are paired in the stable order required by the hybrid query contract. Other builders return or remain a
     * conjunctive boolean query which contains the original branch and the DLS query.
     */
    static boolean isHybridQuery(QueryBuilder query) {
        return query != null && HYBRID_QUERY_NAME.equals(query.getName());
    }

    private static boolean isDlsFilterAppliedToEverySubquery(
        QueryBuilder filteredHybridQuery,
        QueryBuilder filterLevelQueryBuilder,
        List<OriginalSubqueryState> originalSubqueryStates
    ) {
        List<QueryBuilder> filteredSubqueries = directSubqueries(filteredHybridQuery);
        if (filteredSubqueries.size() != originalSubqueryStates.size()) {
            return false;
        }

        List<OriginalSubqueryState> unmatchedOriginalSubqueries = new ArrayList<>(originalSubqueryStates);
        for (QueryBuilder filteredSubquery : filteredSubqueries) {
            OriginalSubqueryState preservedOriginalSubquery = null;
            int preservedOriginalSubqueryIndex = -1;
            for (int i = 0; i < unmatchedOriginalSubqueries.size(); i++) {
                OriginalSubqueryState originalSubquery = unmatchedOriginalSubqueries.get(i);
                if (isDlsFilterAppliedStructurally(filteredSubquery, originalSubquery.query(), filterLevelQueryBuilder)) {
                    if (preservedOriginalSubquery != null && preservedOriginalSubquery.query() != originalSubquery.query()) {
                        // A filtered branch must not merge multiple original hybrid execution branches.
                        return false;
                    }
                    preservedOriginalSubquery = originalSubquery;
                    preservedOriginalSubqueryIndex = i;
                }
            }
            if (preservedOriginalSubquery == null) {
                for (int i = 0; i < unmatchedOriginalSubqueries.size(); i++) {
                    OriginalSubqueryState originalSubquery = unmatchedOriginalSubqueries.get(i);
                    if (isSameQueryType(filteredSubquery, originalSubquery.query())
                        && isEmbeddedDlsFilterApplied(filteredSubquery, originalSubquery, filterLevelQueryBuilder)) {
                        preservedOriginalSubquery = originalSubquery;
                        preservedOriginalSubqueryIndex = i;
                        // Filtered copies cannot be matched by identity, so retain the hybrid builder's stable order.
                        break;
                    }
                }
            }
            if (preservedOriginalSubquery == null) {
                return false;
            }
            preserveQueryMetadata(filteredSubquery, preservedOriginalSubquery.query());
            preserveEmbeddedFilterMetadata(filteredSubquery, preservedOriginalSubquery);
            unmatchedOriginalSubqueries.remove(preservedOriginalSubqueryIndex);
        }
        return unmatchedOriginalSubqueries.isEmpty();
    }

    private static boolean isEmbeddedDlsFilterApplied(
        QueryBuilder filteredSubquery,
        OriginalSubqueryState originalSubquery,
        QueryBuilder filterLevelQueryBuilder
    ) {
        List<QueryBuilder> filteredEmbeddedFilters = directFilters(filteredSubquery);
        if (filteredEmbeddedFilters.size() != 1 || originalSubquery.embeddedFilters().size() > 1) {
            return false;
        }
        QueryBuilder filteredEmbeddedFilter = filteredEmbeddedFilters.get(0);
        if (originalSubquery.embeddedFilters().isEmpty()) {
            return filteredEmbeddedFilter == filterLevelQueryBuilder;
        }
        return isDlsFilterAppliedStructurally(filteredEmbeddedFilter, originalSubquery.embeddedFilters().get(0), filterLevelQueryBuilder);
    }

    private static boolean isDlsFilterAppliedStructurally(
        QueryBuilder filteredSubquery,
        QueryBuilder originalSubquery,
        QueryBuilder filterLevelQueryBuilder
    ) {
        if (filteredSubquery instanceof BoolQueryBuilder boolQuery) {
            return boolQuery.filter().stream().anyMatch(query -> query == filterLevelQueryBuilder)
                && (filteredSubquery == originalSubquery || boolQuery.must().stream().anyMatch(query -> query == originalSubquery));
        }
        if (filteredSubquery instanceof ConstantScoreQueryBuilder filteredConstantScore
            && originalSubquery instanceof ConstantScoreQueryBuilder originalConstantScore) {
            return isDlsFilterAppliedStructurally(
                filteredConstantScore.innerQuery(),
                originalConstantScore.innerQuery(),
                filterLevelQueryBuilder
            );
        }
        return false;
    }

    private static Set<BoolQueryBuilder> findBoolQueriesWithImplicitMinimumShouldMatch(List<OriginalSubqueryState> originalSubqueries) {
        Set<BoolQueryBuilder> boolQueriesWithImplicitMinimumShouldMatch = Collections.newSetFromMap(new IdentityHashMap<>());
        QueryBuilderVisitor visitor = new QueryBuilderVisitor() {
            @Override
            public void accept(QueryBuilder queryBuilder) {
                if (queryBuilder instanceof BoolQueryBuilder boolQuery
                    && boolQuery.minimumShouldMatch() == null
                    && !boolQuery.should().isEmpty()
                    && boolQuery.must().isEmpty()
                    && boolQuery.filter().isEmpty()) {
                    boolQueriesWithImplicitMinimumShouldMatch.add(boolQuery);
                }
            }

            @Override
            public QueryBuilderVisitor getChildVisitor(BooleanClause.Occur occur) {
                return this;
            }
        };
        for (OriginalSubqueryState originalSubquery : originalSubqueries) {
            originalSubquery.query().visit(visitor);
        }
        return boolQueriesWithImplicitMinimumShouldMatch;
    }

    // BoolQueryBuilder.filter mutates the existing query. A filter makes otherwise optional should clauses optional
    // in Lucene, while a bool query containing only should clauses implicitly requires one should clause to match.
    private static void preserveImplicitMinimumShouldMatch(
        Set<BoolQueryBuilder> boolQueriesWithImplicitMinimumShouldMatch,
        QueryBuilder filterLevelQueryBuilder
    ) {
        for (BoolQueryBuilder boolQuery : boolQueriesWithImplicitMinimumShouldMatch) {
            if (boolQuery.filter().stream().anyMatch(query -> query == filterLevelQueryBuilder)) {
                boolQuery.minimumShouldMatch(1);
            }
        }
    }

    private static void preserveEmbeddedFilterMetadata(QueryBuilder filteredSubquery, OriginalSubqueryState originalSubquery) {
        List<QueryBuilder> filteredEmbeddedFilters = directFilters(filteredSubquery);
        if (originalSubquery.embeddedFilters().size() == 1 && filteredEmbeddedFilters.size() == 1) {
            preserveQueryMetadata(filteredEmbeddedFilters.get(0), originalSubquery.embeddedFilters().get(0));
        }
    }

    // ConstantScoreQueryBuilder.filter can return a new builder without copying its boost or query name. This applies
    // both to hybrid subqueries and to filters embedded in plugin query builders.
    private static void preserveQueryMetadata(QueryBuilder filteredSubquery, QueryBuilder originalSubquery) {
        if (filteredSubquery instanceof ConstantScoreQueryBuilder filteredConstantScore
            && originalSubquery instanceof ConstantScoreQueryBuilder originalConstantScore) {
            filteredConstantScore.boost(originalConstantScore.boost());
            filteredConstantScore.queryName(originalConstantScore.queryName());
            preserveQueryMetadata(filteredConstantScore.innerQuery(), originalConstantScore.innerQuery());
        } else if (filteredSubquery != originalSubquery && isSameQueryType(filteredSubquery, originalSubquery)) {
            filteredSubquery.boost(originalSubquery.boost());
            filteredSubquery.queryName(originalSubquery.queryName());
        }
    }

    private static List<OriginalSubqueryState> snapshotOriginalSubqueries(List<QueryBuilder> originalSubqueries) {
        List<OriginalSubqueryState> result = new ArrayList<>(originalSubqueries.size());
        for (QueryBuilder originalSubquery : originalSubqueries) {
            result.add(new OriginalSubqueryState(originalSubquery, directFilters(originalSubquery)));
        }
        return result;
    }

    private static boolean isSameQueryType(QueryBuilder first, QueryBuilder second) {
        return first != null
            && second != null
            && first.getClass() == second.getClass()
            && Objects.equals(first.getName(), second.getName());
    }

    private record OriginalSubqueryState(QueryBuilder query, List<QueryBuilder> embeddedFilters) {
    }

    private static List<QueryBuilder> directFilters(QueryBuilder query) {
        List<QueryBuilder> directFilters = new ArrayList<>();
        query.visit(new DirectFilterCollector(directFilters, false));
        return directFilters;
    }

    private static List<QueryBuilder> directSubqueries(QueryBuilder query) {
        List<QueryBuilder> directSubqueries = new ArrayList<>();
        query.visit(new DirectSubqueryCollector(directSubqueries, false));
        return directSubqueries;
    }

    private static final class DirectSubqueryCollector implements QueryBuilderVisitor {
        private final List<QueryBuilder> directSubqueries;
        private final boolean collect;

        private DirectSubqueryCollector(List<QueryBuilder> directSubqueries, boolean collect) {
            this.directSubqueries = directSubqueries;
            this.collect = collect;
        }

        @Override
        public void accept(QueryBuilder queryBuilder) {
            if (collect) {
                directSubqueries.add(queryBuilder);
            }
        }

        @Override
        public QueryBuilderVisitor getChildVisitor(BooleanClause.Occur occur) {
            return collect ? QueryBuilderVisitor.NO_OP_VISITOR : new DirectSubqueryCollector(directSubqueries, true);
        }
    }

    private static final class DirectFilterCollector implements QueryBuilderVisitor {
        private final List<QueryBuilder> directFilters;
        private final boolean collect;

        private DirectFilterCollector(List<QueryBuilder> directFilters, boolean collect) {
            this.directFilters = directFilters;
            this.collect = collect;
        }

        @Override
        public void accept(QueryBuilder queryBuilder) {
            if (collect) {
                directFilters.add(queryBuilder);
            }
        }

        @Override
        public QueryBuilderVisitor getChildVisitor(BooleanClause.Occur occur) {
            if (collect || occur != BooleanClause.Occur.FILTER) {
                return QueryBuilderVisitor.NO_OP_VISITOR;
            }
            return new DirectFilterCollector(directFilters, true);
        }
    }

    private boolean handle(GetRequest getRequest, DlsFilter filter) {
        filter.lookupDocuments().applyTo(threadContext);

        SearchRequest searchRequest = new SearchRequest(getRequest.indices());
        BoolQueryBuilder query = QueryBuilders.boolQuery().must(QueryBuilders.idsQuery().addIds(getRequest.id())).must(filter.query());
        searchRequest.source(SearchSourceBuilder.searchSource().query(query));

        nodeClient.search(searchRequest, new ActionListener<SearchResponse>() {
            @Override
            public void onResponse(SearchResponse response) {
                try {

                    long hits = Objects.requireNonNull(response.getHits().getTotalHits()).value();

                    @SuppressWarnings("unchecked")
                    ActionListener<GetResponse> getListener = (ActionListener<GetResponse>) listener;
                    if (hits == 1) {
                        getListener.onResponse(new GetResponse(searchHitToGetResult(response.getHits().getAt(0))));
                    } else if (hits == 0) {
                        getListener.onResponse(
                            new GetResponse(
                                new GetResult(
                                    searchRequest.indices()[0],
                                    getRequest.id(),
                                    SequenceNumbers.UNASSIGNED_SEQ_NO,
                                    SequenceNumbers.UNASSIGNED_PRIMARY_TERM,
                                    -1,
                                    false,
                                    null,
                                    null,
                                    null
                                )
                            )
                        );
                    } else {
                        log.error("Unexpected hit count " + hits + " in " + response);
                        listener.onFailure(new OpenSearchSecurityException("Internal error when performing DLS"));
                    }

                } catch (Exception e) {
                    listener.onFailure(e);
                }
            }

            @Override
            public void onFailure(Exception e) {
                listener.onFailure(e);
            }
        });

        return false;

    }

    private boolean handle(MultiGetRequest multiGetRequest, DlsFilter filter) {
        filter.lookupDocuments().applyTo(threadContext);

        Map<String, Set<String>> idsGroupedByIndex = multiGetRequest.getItems()
            .stream()
            .collect(Collectors.groupingBy((item) -> item.index(), Collectors.mapping((item) -> item.id(), Collectors.toSet())));
        Set<String> indices = idsGroupedByIndex.keySet();
        SearchRequest searchRequest = new SearchRequest(indices.toArray(new String[indices.size()]));

        BoolQueryBuilder query;

        if (indices.size() == 1) {
            Set<String> ids = idsGroupedByIndex.get(indices.iterator().next());
            query = QueryBuilders.boolQuery()
                .must(QueryBuilders.idsQuery().addIds(ids.toArray(new String[ids.size()])))
                .must(filter.query());
        } else {
            BoolQueryBuilder mgetQuery = QueryBuilders.boolQuery().minimumShouldMatch(1);

            for (Map.Entry<String, Set<String>> entry : idsGroupedByIndex.entrySet()) {
                BoolQueryBuilder indexQuery = QueryBuilders.boolQuery()
                    .must(QueryBuilders.termQuery("_index", entry.getKey()))
                    .must(QueryBuilders.idsQuery().addIds(entry.getValue().toArray(new String[entry.getValue().size()])));

                mgetQuery.should(indexQuery);
            }

            query = QueryBuilders.boolQuery().must(mgetQuery).must(filter.query());
        }

        searchRequest.source(SearchSourceBuilder.searchSource().query(query));

        nodeClient.search(searchRequest, new ActionListener<SearchResponse>() {
            @Override
            public void onResponse(SearchResponse response) {
                try {

                    List<MultiGetItemResponse> itemResponses = new ArrayList<>(response.getHits().getHits().length);

                    for (SearchHit hit : response.getHits().getHits()) {
                        itemResponses.add(new MultiGetItemResponse(new GetResponse(searchHitToGetResult(hit)), null));
                    }

                    @SuppressWarnings("unchecked")
                    ActionListener<MultiGetResponse> multiGetListener = (ActionListener<MultiGetResponse>) listener;
                    multiGetListener.onResponse(
                        new MultiGetResponse(itemResponses.toArray(new MultiGetItemResponse[itemResponses.size()]))
                    );
                } catch (Exception e) {
                    listener.onFailure(e);
                }
            }

            @Override
            public void onFailure(Exception e) {
                listener.onFailure(e);
            }
        });

        return false;

    }

    private boolean handle(ClusterSearchShardsRequest request) {
        listener.onFailure(
            new OpenSearchSecurityException(
                "Filter-level DLS via cross cluster search is not available for scrolling and minimize_roundtrips=true"
            )
        );
        return false;
    }

    private GetResult searchHitToGetResult(SearchHit hit) {

        if (log.isDebugEnabled()) {
            log.debug("Converting to GetResult:\n" + hit);
        }

        Map<String, DocumentField> fields = hit.getFields();
        Map<String, DocumentField> documentFields;
        Map<String, DocumentField> metadataFields;

        if (fields.isEmpty()) {
            documentFields = Collections.emptyMap();
            metadataFields = Collections.emptyMap();
        } else {
            IndexMetadata indexMetadata = clusterService.state().getMetadata().indices().get(hit.getIndex());
            IndexService indexService = indexMetadata != null ? indicesService.indexService(indexMetadata.getIndex()) : null;

            if (indexService != null) {
                documentFields = new HashMap<>(fields.size());
                metadataFields = new HashMap<>();
                MapperService mapperService = indexService.mapperService();

                for (Map.Entry<String, DocumentField> entry : fields.entrySet()) {
                    if (mapperService.isMetadataField(entry.getKey())) {
                        metadataFields.put(entry.getKey(), entry.getValue());
                    } else {
                        documentFields.put(entry.getKey(), entry.getValue());
                    }
                }

                if (log.isDebugEnabled()) {
                    log.debug("Partitioned fields: " + metadataFields + "; " + documentFields);
                }

            } else {
                if (log.isWarnEnabled()) {
                    log.warn(
                        "Could not find IndexService for "
                            + hit.getIndex()
                            + "; assuming all fields as document fields."
                            + "This should not happen, however this should also not pose a big problem as ES mixes the fields again anyway.\n"
                            + "IndexMetadata: "
                            + indexMetadata
                    );
                }

                documentFields = fields;
                metadataFields = Collections.emptyMap();
            }
        }

        return new GetResult(
            hit.getIndex(),
            hit.getId(),
            hit.getSeqNo(),
            hit.getPrimaryTerm(),
            hit.getVersion(),
            true,
            hit.getSourceRef(),
            documentFields,
            metadataFields
        );
    }

    private DlsFilter buildDlsFilter(String localClusterAlias) {
        Map<String, DlsRestriction> filterLevelQueries = dlsRestrictionMap.getIndexMap();

        BoolQueryBuilder dlsQueryBuilder = QueryBuilders.boolQuery().minimumShouldMatch(1);
        DocumentAllowList documentAllowlist = new DocumentAllowList();

        int queryCount = 0;

        Set<String> indices = resolved.local().names(clusterService.state());

        for (String index : indices) {
            String prefixedIndex;

            if (localClusterAlias != null) {
                prefixedIndex = localClusterAlias + ":" + index;
            } else {
                prefixedIndex = index;
            }

            DlsRestriction dlsRestriction = filterLevelQueries.get(index);

            if (dlsRestriction == null || dlsRestriction.isUnrestricted()) {
                if (requiresIndexScoping) {
                    // This index has no DLS configured, thus it is unrestricted.
                    // To allow the index in a complex query, we need to add the query below to let the index pass.
                    dlsQueryBuilder.should(QueryBuilders.termQuery("_index", prefixedIndex));
                }
                continue;
            }

            for (DocumentPrivileges.RenderedDlsQuery parsedDlsQuery : dlsRestriction.getQueries()) {
                queryCount++;

                if (!requiresIndexScoping) {
                    dlsQueryBuilder.should(parsedDlsQuery.getQueryBuilder());
                } else {
                    // The original request referred to several indices. That's why we have to scope each query to the index it is meant for
                    dlsQueryBuilder.should(
                        QueryBuilders.boolQuery()
                            .must(QueryBuilders.termQuery("_index", prefixedIndex))
                            .must(parsedDlsQuery.getQueryBuilder())
                    );
                }

                Set<QueryBuilder> queryBuilders = QueryBuilderTraverser.findAll(
                    parsedDlsQuery.getQueryBuilder(),
                    (q) -> (q instanceof TermsQueryBuilder) && ((TermsQueryBuilder) q).termsLookup() != null
                );

                for (QueryBuilder queryBuilder : queryBuilders) {
                    TermsQueryBuilder termsQueryBuilder = (TermsQueryBuilder) queryBuilder;
                    final var lookupIndex = termsQueryBuilder.termsLookup().index();
                    final var lookupId = termsQueryBuilder.termsLookup().id();

                    if (lookupId != null) {
                        documentAllowlist.add(lookupIndex, lookupId);
                    } else {
                        documentAllowlist.add(lookupIndex, DocumentAllowList.ANY_DOCUMENT_ID);
                    }
                }
            }

        }

        return queryCount == 0 ? null : new DlsFilter(dlsQueryBuilder, documentAllowlist);
    }

    private record DlsFilter(BoolQueryBuilder query, DocumentAllowList lookupDocuments) {
    }
}
