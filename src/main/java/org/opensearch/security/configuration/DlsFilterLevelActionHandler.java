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
import java.util.function.LongSupplier;
import java.util.stream.Collectors;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.lucene.search.BooleanClause;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionType;
import org.opensearch.action.admin.cluster.shards.ClusterSearchShardsRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.search.MultiSearchRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchScrollAction;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.OptionallyResolvedIndices;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.document.DocumentField;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.util.concurrent.ThreadContext.StoredContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexService;
import org.opensearch.index.get.GetResult;
import org.opensearch.index.mapper.MapperService;
import org.opensearch.index.query.BaseQueryRewriteContext;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.ConstantScoreQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.QueryRewriteContext;
import org.opensearch.index.query.Rewriteable;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.index.seqno.SequenceNumbers;
import org.opensearch.indices.IndicesService;
import org.opensearch.script.mustache.MultiSearchTemplateAction;
import org.opensearch.script.mustache.SearchTemplateAction;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.privileges.dlsfls.IndexToRuleMap;
import org.opensearch.security.queries.QueryBuilderTraverser;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.util.ParentChildrenQueryDetector;
import org.opensearch.tasks.Task;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.FilterClient;
import org.opensearch.transport.client.ParentTaskAssigningClient;

public class DlsFilterLevelActionHandler {
    private static final Logger log = LogManager.getLogger(DlsFilterLevelActionHandler.class);
    private static final String HYBRID_QUERY_NAME = "hybrid";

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

        String action = context.getAction();
        ActionRequest request = context.getRequest();

        if (threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE) != null
            || threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED) != null) {
            // The marker belongs to the search which was rewritten. A GET or multi-GET which is issued while this search is
            // processed, such as the GET of a terms lookup, is converted on its own.
            if (!(request instanceof GetRequest || request instanceof MultiGetRequest)) {
                return true;
            }
        }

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
            queryHandling
        ).handle();
    }

    /**
     * Returns true if the request is the search request to which this class added the filter-level DLS query.
     */
    static boolean isFilterLevelDlsRequest(ActionRequest request, ThreadContext threadContext) {
        Set<?> requests = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_REQUEST);
        return request != null && requests != null && requests.contains(request);
    }

    /**
     * Remembers a search request to which this class added a filter-level DLS query. A GET which is issued while another
     * search is processed is converted into a search on its own, so the set is shared by the requests of the context.
     */
    static void rememberFilterLevelDlsRequest(ThreadContext threadContext, SearchRequest searchRequest) {
        Set<SearchRequest> requests = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_REQUEST);
        if (requests == null) {
            requests = Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_REQUEST, requests);
        }
        requests.add(searchRequest);
    }

    /**
     * Adds the DLS query to a search request which is issued by another search request with filter-level DLS, for example
     * by the rewrite of a terms lookup with a query. Unlike {@link #handle}, the request is not dispatched again, as the
     * filter-level DLS header is already present. If a DLS rule of the indices of the request contains a terms lookup, it
     * cannot be resolved here, so the request is rejected.
     *
     * @return true if the request can be processed further, false if the listener was notified of a failure
     */
    static boolean handleNestedSearch(
        PrivilegesEvaluationContext context,
        IndexToRuleMap<DlsRestriction> dlsRestrictionMap,
        ActionListener<?> listener,
        ClusterService clusterService,
        ThreadContext threadContext
    ) {
        if (!(context.getRequest() instanceof SearchRequest searchRequest)) {
            listener.onFailure(new OpenSearchSecurityException("Unsupported request type for filter level DLS: " + context.getAction()));
            return false;
        }

        final DlsFilter filter;
        try {
            DlsFilterLevelActionHandler handler = new DlsFilterLevelActionHandler(
                context,
                dlsRestrictionMap,
                listener,
                null,
                clusterService,
                null,
                threadContext,
                QueryHandling.FILTER_LEVEL
            );
            filter = handler.buildDlsFilter(searchRequest.getLocalClusterAlias());
        } catch (Exception e) {
            log.error("Unable to handle filter level DLS", e);
            listener.onFailure(new OpenSearchSecurityException("Unable to handle filter level DLS", e));
            return false;
        }

        if (filter == null) {
            return true;
        }

        if (!filter.lookupDocuments().isEmpty()) {
            listener.onFailure(
                new OpenSearchSecurityException(
                    "Unable to handle filter level DLS for a search which is issued by another search and uses a terms lookup in DLS",
                    RestStatus.FORBIDDEN
                )
            );
            return false;
        }

        searchRequest.requestCache(Boolean.FALSE);
        return applyDlsFilter(searchRequest, filter.query(), false, listener);
    }

    /**
     * Sends the search request. The request is remembered while it is dispatched, so that search requests which are issued
     * by it, for example by the rewrite of a terms lookup with a query, can be told apart from it.
     */
    private void executeSearch(SearchRequest searchRequest, ActionListener<SearchResponse> searchListener) {
        rememberFilterLevelDlsRequest(threadContext, searchRequest);
        nodeClient.search(searchRequest, searchListener);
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
    private final Task task;

    DlsFilterLevelActionHandler(
        PrivilegesEvaluationContext context,
        IndexToRuleMap<DlsRestriction> dlsRestrictionMap,
        ActionListener<?> listener,
        Client nodeClient,
        ClusterService clusterService,
        IndicesService indicesService,
        ThreadContext threadContext,
        QueryHandling queryHandling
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
        this.task = context.getTask();

        this.requiresIndexScoping = resolved instanceof ResolvedIndices resolvedIndices
            ? resolvedIndices.local().names().size() != 1
            : true;
    }

    private boolean handle() {
        final DlsFilter filter;
        try {
            final String localClusterAlias = request instanceof SearchRequest searchRequest ? searchRequest.getLocalClusterAlias() : null;
            filter = buildDlsFilter(localClusterAlias);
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
            failFilterLevelDls(e);
            return false;
        }

        if (request instanceof ClusterSearchShardsRequest clusterSearchShardsRequest) {
            return handle(clusterSearchShardsRequest);
        }

        if (filter.lookupDocuments().isEmpty()) {
            return dispatch(filter.query());
        }

        resolveLookupsAndDispatch(filter);
        return false;
    }

    /**
     * Sends the request with the given DLS filter. The marker header added here stays active while nodeClient dispatches the
     * child request and is propagated to local search work; closing the stored context restores the caller's headers.
     */
    private boolean dispatch(BoolQueryBuilder filterQuery) {
        try (StoredContext ignored = threadContext.newStoredContext(true)) {
            // The header is already present if this request is issued while another search is processed
            if (threadContext.getHeader(queryHandling.completionHeader) == null) {
                threadContext.putHeader(queryHandling.completionHeader, "true");
            }

            if (request instanceof SearchRequest searchRequest) {
                return handle(searchRequest, filterQuery);
            } else if (request instanceof GetRequest getRequest) {
                return handle(getRequest, filterQuery);
            } else if (request instanceof MultiGetRequest multiGetRequest) {
                return handle(multiGetRequest, filterQuery);
            } else {
                return failUnsupportedRequest();
            }
        }
    }

    /**
     * Resolves the terms lookups of the DLS rules before the request is sent. Only the DLS filter is rewritten, so the
     * requests issued by this rewrite are the lookups which are defined by the DLS rules, and the document allow list is
     * applied to these requests. Lookups in the query of the request are resolved when the request is executed.
     */
    private void resolveLookupsAndDispatch(DlsFilter filter) {
        try {
            final long now = request instanceof SearchRequest searchRequest
                ? searchRequest.getOrCreateAbsoluteStartMillis()
                : System.currentTimeMillis();
            final LongSupplier nowSupplier = () -> now;
            final QueryRewriteContext baseContext = indicesService.getRewriteContext(nowSupplier);
            final QueryRewriteContext lookupContext = new BaseQueryRewriteContext(
                baseContext.getXContentRegistry(),
                baseContext.getWriteableRegistry(),
                createLookupClient(filter.lookupDocuments()),
                nowSupplier
            );

            QueryBuilder dlsQuery = filter.query();
            Rewriteable.rewriteAndFetch(dlsQuery, lookupContext, ActionListener.wrap(resolved -> {
                // A rewrite may replace the outer bool query, for example with match_none
                BoolQueryBuilder resolvedFilter = resolved instanceof BoolQueryBuilder bool
                    ? bool
                    : QueryBuilders.boolQuery().must(resolved);
                dispatch(resolvedFilter);
            }, this::failFilterLevelDls));
        } catch (Exception e) {
            failFilterLevelDls(e);
        }
    }

    /**
     * Returns a client for the lookup requests of the DLS rules. The document allow list is applied to a request that is
     * covered by it. The response is handled in the context of the caller again, so the allow list does not reach requests
     * which are sent afterwards.
     */
    private Client createLookupClient(DocumentAllowList lookupDocuments) {
        final Client client = task == null ? nodeClient : new ParentTaskAssigningClient(nodeClient, clusterService.localNode(), task);
        return new FilterClient(client) {
            @Override
            protected <Req extends ActionRequest, Res extends ActionResponse> void doExecute(
                ActionType<Res> actionType,
                Req lookupRequest,
                ActionListener<Res> lookupListener
            ) {
                ActionListener<Res> callerContextListener = new ContextPreservingActionListener<>(
                    threadContext.newRestorableContext(true),
                    lookupListener
                );
                try (StoredContext ignored = threadContext.newStoredContext(true)) {
                    if (lookupDocuments.isAllowed(lookupRequest)) {
                        lookupDocuments.applyTo(threadContext);
                    }
                    super.doExecute(actionType, lookupRequest, callerContextListener);
                }
            }
        };
    }

    private boolean failUnsupportedRequest() {
        log.error("Unsupported request type for filter level DLS: " + request);
        listener.onFailure(
            new OpenSearchSecurityException(
                "Unsupported request type for filter level DLS: " + action + "; " + request.getClass().getName()
            )
        );
        return false;
    }

    private void failFilterLevelDls(Exception e) {
        log.error("Unable to handle filter level DLS", e);
        listener.onFailure(new OpenSearchSecurityException("Unable to handle filter level DLS", e));
    }

    /**
     * Adds the DLS filter to the query of the search request.
     *
     * @return false if the filter cannot be added; the listener is notified of the failure in this case
     */
    private static boolean applyDlsFilter(
        SearchRequest searchRequest,
        BoolQueryBuilder filterQuery,
        boolean injectIntoHybrid,
        ActionListener<?> listener
    ) {
        SearchSourceBuilder searchSource = getOrCreateSearchSource(searchRequest);
        QueryBuilder query = searchSource.query();
        if (query != null && ParentChildrenQueryDetector.hasParentOrChildQuery(query)) {
            listener.onFailure(new OpenSearchSecurityException("Unable to handle filter level DLS for parent or child queries"));
            return false;
        }

        return tryApplyFilterLevelDls(searchSource, filterQuery, injectIntoHybrid, listener);
    }

    private boolean handle(SearchRequest searchRequest, BoolQueryBuilder filterQuery) {
        if (!applyDlsFilter(searchRequest, filterQuery, queryHandling.injectIntoHybrid, listener)) {
            return false;
        }

        executeSearch(searchRequest, new ActionListener<SearchResponse>() {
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

    private boolean handle(GetRequest getRequest, BoolQueryBuilder filterQuery) {
        SearchRequest searchRequest = new SearchRequest(getRequest.indices());
        BoolQueryBuilder query = QueryBuilders.boolQuery().must(QueryBuilders.idsQuery().addIds(getRequest.id())).must(filterQuery);
        searchRequest.source(SearchSourceBuilder.searchSource().query(query));

        executeSearch(searchRequest, new ActionListener<SearchResponse>() {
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

    private boolean handle(MultiGetRequest multiGetRequest, BoolQueryBuilder filterQuery) {
        Map<String, Set<String>> idsGroupedByIndex = multiGetRequest.getItems()
            .stream()
            .collect(Collectors.groupingBy((item) -> item.index(), Collectors.mapping((item) -> item.id(), Collectors.toSet())));
        Set<String> indices = idsGroupedByIndex.keySet();
        SearchRequest searchRequest = new SearchRequest(indices.toArray(new String[indices.size()]));

        BoolQueryBuilder query;

        if (indices.size() == 1) {
            Set<String> ids = idsGroupedByIndex.get(indices.iterator().next());
            query = QueryBuilders.boolQuery().must(QueryBuilders.idsQuery().addIds(ids.toArray(new String[ids.size()]))).must(filterQuery);
        } else {
            BoolQueryBuilder mgetQuery = QueryBuilders.boolQuery().minimumShouldMatch(1);

            for (Map.Entry<String, Set<String>> entry : idsGroupedByIndex.entrySet()) {
                BoolQueryBuilder indexQuery = QueryBuilders.boolQuery()
                    .must(QueryBuilders.termQuery("_index", entry.getKey()))
                    .must(QueryBuilders.idsQuery().addIds(entry.getValue().toArray(new String[entry.getValue().size()])));

                mgetQuery.should(indexQuery);
            }

            query = QueryBuilders.boolQuery().must(mgetQuery).must(filterQuery);
        }

        searchRequest.source(SearchSourceBuilder.searchSource().query(query));

        executeSearch(searchRequest, new ActionListener<SearchResponse>() {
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
