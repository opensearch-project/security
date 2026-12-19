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

import org.apache.lucene.search.BooleanClause;

import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.fetch.ShardFetchRequest;
import org.opensearch.search.internal.AliasFilter;
import org.opensearch.search.internal.ReaderContext;
import org.opensearch.search.internal.SearchContext;
import org.opensearch.search.internal.ShardSearchRequest;
import org.opensearch.search.internal.VisibleSubsetQueryBuilder;
import org.opensearch.search.query.QuerySearchRequest;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.transport.TransportRequest;

/**
 * Tracks the {@link VisibleSubsetQueryBuilder} that DLS adds to a search on the coordinating node, so each shard knows
 * whether its relevance statistics are already scoped to the documents DLS admits.
 * <p>
 * Core accepts one visible subset per search. An alias with the {@code filtered_stats} scoring mode declares its own
 * filter, so a shard combines that filter into the DLS declaration and lets the alias filter only restrict documents.
 */
public final class DlsVisibleSubset {

    /** Reader context key that keeps the declaration for the later pages of a scroll, which lose the request headers. */
    static final String SCROLL_CONTEXT_KEY = ConfigConstants.OPENDISTRO_SECURITY_DLS_VISIBLE_SUBSET_DECLARED;

    private DlsVisibleSubset() {}

    /** Records in the request headers that the search carries the DLS declaration. */
    static void markDeclared(ThreadContext threadContext) {
        if (threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_VISIBLE_SUBSET_DECLARED) == null) {
            threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_VISIBLE_SUBSET_DECLARED, "true");
        }
    }

    /**
     * Keeps the declaration of a new scroll for its later pages.
     *
     * @param readerContext the reader context of the new scroll
     * @param threadContext the context with the request headers
     */
    public static void onNewScrollContext(ReaderContext readerContext, ThreadContext threadContext) {
        if (threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_VISIBLE_SUBSET_DECLARED) != null) {
            readerContext.putInContext(SCROLL_CONTEXT_KEY, Boolean.TRUE);
        }
    }

    /** Whether the coordinating node declared the DLS restriction in the search that {@code searchContext} runs. */
    static boolean isDeclared(SearchContext searchContext, ThreadContext threadContext) {
        if (threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_VISIBLE_SUBSET_DECLARED) != null) {
            return true;
        }
        ReaderContext readerContext = searchContext.readerContext();
        return readerContext != null && Boolean.TRUE.equals(readerContext.getFromContext(SCROLL_CONTEXT_KEY));
    }

    /**
     * Combines a {@code filtered_stats} alias filter into the DLS declaration of a shard search before the shard parses
     * it. The declaration then admits only the documents that both the alias and DLS admit, and the alias filter still
     * restricts the documents through the {@code unfiltered_stats} scoring mode.
     * <p>
     * Only a declaration that is a filter clause of the top-level boolean query can be combined. Otherwise, as in a
     * hybrid query, the shard scores with statistics over the documents DLS admits.
     *
     * @param request a transport request that a shard receives
     * @param threadContext the context with the request headers
     */
    public static void combineAliasFilter(TransportRequest request, ThreadContext threadContext) {
        if (threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_VISIBLE_SUBSET_DECLARED) == null) {
            return;
        }
        if (request instanceof ShardSearchRequest shardSearchRequest) {
            combineAliasFilter(shardSearchRequest);
        } else if (request instanceof QuerySearchRequest querySearchRequest && querySearchRequest.shardSearchRequest() != null) {
            combineAliasFilter(querySearchRequest.shardSearchRequest());
        } else if (request instanceof ShardFetchRequest fetchRequest && fetchRequest.getShardSearchRequest() != null) {
            combineAliasFilter(fetchRequest.getShardSearchRequest());
        }
    }

    static void combineAliasFilter(ShardSearchRequest request) {
        AliasFilter aliasFilter = request.getAliasFilter();
        SearchSourceBuilder source = request.source();
        if (aliasFilter == null
            || aliasFilter.getScoringMode() != AliasFilter.ScoringMode.FILTERED_STATS
            || aliasFilter.getQueryBuilder() == null
            || source == null
            || source.query() == null
            || containsDeclaration(source.query()) == false) {
            return;
        }
        QueryBuilder combined = withAliasFilter(source.query(), aliasFilter.getQueryBuilder());
        if (combined != null) {
            // Copy: the shard requests of a node can share one source.
            request.source(source.shallowCopy().query(combined));
        }
        request.setAliasFilter(
            new AliasFilter(aliasFilter.getQueryBuilder(), AliasFilter.ScoringMode.UNFILTERED_STATS, aliasFilter.getAliases())
        );
    }

    /**
     * Returns a copy of a top-level boolean query whose declarations also require {@code aliasFilter}, or null when the
     * query has no declaration among its filter clauses.
     */
    static QueryBuilder withAliasFilter(QueryBuilder query, QueryBuilder aliasFilter) {
        if (!(query instanceof BoolQueryBuilder bool)
            || bool.filter().stream().noneMatch(clause -> clause instanceof VisibleSubsetQueryBuilder)) {
            return null;
        }
        BoolQueryBuilder copy = QueryBuilders.boolQuery()
            .boost(bool.boost())
            .queryName(bool.queryName())
            .minimumShouldMatch(bool.minimumShouldMatch())
            .adjustPureNegative(bool.adjustPureNegative());
        bool.must().forEach(copy::must);
        bool.should().forEach(copy::should);
        bool.mustNot().forEach(copy::mustNot);
        for (QueryBuilder clause : bool.filter()) {
            copy.filter(
                clause instanceof VisibleSubsetQueryBuilder declaration
                    ? new VisibleSubsetQueryBuilder(QueryBuilders.boolQuery().filter(declaredFilter(declaration)).filter(aliasFilter))
                    : clause
            );
        }
        return copy;
    }

    /** The filter a declaration holds, which the builder exposes only to a visitor as its first child. */
    static QueryBuilder declaredFilter(VisibleSubsetQueryBuilder declaration) {
        QueryBuilder[] filter = { null };
        declaration.visit(new QueryBuilderVisitor() {
            @Override
            public void accept(QueryBuilder qb) {}

            @Override
            public QueryBuilderVisitor getChildVisitor(BooleanClause.Occur occur) {
                return new QueryBuilderVisitor() {
                    @Override
                    public void accept(QueryBuilder qb) {
                        if (filter[0] == null) {
                            filter[0] = qb;
                        }
                    }

                    @Override
                    public QueryBuilderVisitor getChildVisitor(BooleanClause.Occur occur) {
                        return QueryBuilderVisitor.NO_OP_VISITOR;
                    }
                };
            }
        });
        if (filter[0] == null) {
            throw new IllegalStateException("A visible subset declaration did not expose its filter");
        }
        return filter[0];
    }

    /** Whether a query holds a {@link VisibleSubsetQueryBuilder} at any depth. */
    static boolean containsDeclaration(QueryBuilder query) {
        boolean[] found = { false };
        query.visit(new QueryBuilderVisitor() {
            @Override
            public void accept(QueryBuilder qb) {
                found[0] |= qb instanceof VisibleSubsetQueryBuilder;
            }

            @Override
            public QueryBuilderVisitor getChildVisitor(BooleanClause.Occur occur) {
                return this;
            }
        });
        return found[0];
    }
}
