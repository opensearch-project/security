/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.util.List;

import org.apache.lucene.search.ConstantScoreQuery;
import org.apache.lucene.search.MatchAllDocsQuery;
import org.apache.lucene.search.similarities.BooleanSimilarity;
import org.junit.Test;

import org.opensearch.Version;
import org.opensearch.action.search.SearchType;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.IndexSettings;
import org.opensearch.index.mapper.MapperService;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.ParsedQuery;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.QueryShardContext;
import org.opensearch.index.shard.IndexShard;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.internal.AliasFilter;
import org.opensearch.search.internal.ContextIndexSearcher;
import org.opensearch.search.internal.ReaderContext;
import org.opensearch.search.internal.SearchContext;
import org.opensearch.search.internal.ShardSearchRequest;
import org.opensearch.search.internal.VisibleSubsetDeclarations;
import org.opensearch.search.internal.VisibleSubsetQueryBuilder;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.dlsfls.DlsFlsBaseContext;
import org.opensearch.security.privileges.dlsfls.DlsFlsProcessedConfig;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.privileges.dlsfls.FieldPrivileges;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class DlsVisibleSubsetTest {

    private static final String INDEX = "index";
    private static final QueryBuilder DLS = QueryBuilders.termQuery("dept", "cardiology");
    private static final QueryBuilder ALIAS = QueryBuilders.termQuery("region", "z");

    @Test
    public void combinesAFilteredStatsAliasIntoTheDeclarationOfReaderLevelDls() {
        QueryBuilder query = QueryBuilders.boolQuery().must(QueryBuilders.matchAllQuery()).filter(new VisibleSubsetQueryBuilder(DLS));
        assertAliasCombined(query);
    }

    @Test
    public void combinesAFilteredStatsAliasIntoTheDeclarationOfFilterLevelDls() {
        QueryBuilder query = QueryBuilders.boolQuery()
            .filter(new VisibleSubsetQueryBuilder(DLS))
            .must(QueryBuilders.matchQuery("content", "note"))
            .boost(2f)
            .queryName("named");
        BoolQueryBuilder combined = assertAliasCombined(query);
        assertThat(combined.boost(), is(2f));
        assertThat(combined.queryName(), is("named"));
    }

    private static BoolQueryBuilder assertAliasCombined(QueryBuilder query) {
        SearchSourceBuilder source = new SearchSourceBuilder().query(query).size(7);
        ShardSearchRequest request = shardRequest(source, AliasFilter.ScoringMode.FILTERED_STATS);

        DlsVisibleSubset.combineAliasFilter(request, declaredContext());

        assertThat(request.getAliasFilter().getScoringMode(), is(AliasFilter.ScoringMode.UNFILTERED_STATS));
        assertThat("the alias filter still restricts the documents", request.getAliasFilter().getQueryBuilder(), equalTo(ALIAS));
        assertThat(request.getAliasFilter().getAliases(), equalTo(new String[] { "alias" }));
        assertThat("the shared source is not changed", source.query(), sameInstance(query));
        assertThat(request.source().size(), is(7));

        BoolQueryBuilder original = (BoolQueryBuilder) query;
        BoolQueryBuilder combined = (BoolQueryBuilder) request.source().query();
        assertThat(combined.must(), equalTo(original.must()));
        assertThat(combined.filter(), hasSize(1));
        VisibleSubsetQueryBuilder declaration = (VisibleSubsetQueryBuilder) combined.filter().get(0);
        assertThat(DlsVisibleSubset.declaredFilter(declaration), equalTo(QueryBuilders.boolQuery().filter(DLS).filter(ALIAS)));

        // A later phase of the same search receives the changed request again.
        QueryBuilder once = request.source().query();
        DlsVisibleSubset.combineAliasFilter(request, declaredContext());
        assertThat(request.source().query(), sameInstance(once));
        return combined;
    }

    @Test
    public void yieldsTheAliasDeclarationToANestedDeclaration() {
        // As in a hybrid query, the declaration is not a filter clause of the top-level query.
        QueryBuilder query = QueryBuilders.boolQuery()
            .must(QueryBuilders.boolQuery().filter(new VisibleSubsetQueryBuilder(DLS)))
            .must(QueryBuilders.boolQuery().filter(new VisibleSubsetQueryBuilder(DLS)));
        ShardSearchRequest request = shardRequest(new SearchSourceBuilder().query(query), AliasFilter.ScoringMode.FILTERED_STATS);

        DlsVisibleSubset.combineAliasFilter(request, declaredContext());

        assertThat(request.source().query(), sameInstance(query));
        assertThat(request.getAliasFilter().getScoringMode(), is(AliasFilter.ScoringMode.UNFILTERED_STATS));
        assertThat(request.getAliasFilter().getQueryBuilder(), equalTo(ALIAS));
    }

    @Test
    public void keepsTheAliasDeclarationOfASearchThatDlsDidNotDeclare() {
        QueryBuilder declared = QueryBuilders.boolQuery().must(QueryBuilders.matchAllQuery()).filter(new VisibleSubsetQueryBuilder(DLS));

        ShardSearchRequest withoutHeader = shardRequest(new SearchSourceBuilder().query(declared), AliasFilter.ScoringMode.FILTERED_STATS);
        DlsVisibleSubset.combineAliasFilter(withoutHeader, new ThreadContext(Settings.EMPTY));
        assertThat(withoutHeader.getAliasFilter().getScoringMode(), is(AliasFilter.ScoringMode.FILTERED_STATS));
        assertThat(withoutHeader.source().query(), sameInstance(declared));

        QueryBuilder undeclared = QueryBuilders.matchAllQuery();
        ShardSearchRequest withoutDeclaration = shardRequest(
            new SearchSourceBuilder().query(undeclared),
            AliasFilter.ScoringMode.FILTERED_STATS
        );
        DlsVisibleSubset.combineAliasFilter(withoutDeclaration, declaredContext());
        assertThat(withoutDeclaration.getAliasFilter().getScoringMode(), is(AliasFilter.ScoringMode.FILTERED_STATS));

        ShardSearchRequest unfiltered = shardRequest(new SearchSourceBuilder().query(declared), AliasFilter.ScoringMode.UNFILTERED_STATS);
        DlsVisibleSubset.combineAliasFilter(unfiltered, declaredContext());
        assertThat(unfiltered.source().query(), sameInstance(declared));
    }

    @Test
    public void keepsTheDeclarationForTheLaterPagesOfAScroll() {
        ThreadContext firstPage = declaredContext();
        ReaderContext readerContext = mock(ReaderContext.class);
        Object[] stored = { null };
        doAnswer(invocation -> stored[0] = invocation.getArgument(1)).when(readerContext)
            .putInContext(org.mockito.ArgumentMatchers.eq(DlsVisibleSubset.SCROLL_CONTEXT_KEY), any());
        when(readerContext.getFromContext(DlsVisibleSubset.SCROLL_CONTEXT_KEY)).thenAnswer(invocation -> stored[0]);
        SearchContext searchContext = mock(SearchContext.class);
        when(searchContext.readerContext()).thenReturn(readerContext);

        ThreadContext laterPage = new ThreadContext(Settings.EMPTY);
        assertThat(DlsVisibleSubset.isDeclared(searchContext, laterPage), is(false));
        DlsVisibleSubset.onNewScrollContext(readerContext, firstPage);
        assertThat(DlsVisibleSubset.isDeclared(searchContext, laterPage), is(true));
        assertThat(DlsVisibleSubset.isDeclared(mock(SearchContext.class), firstPage), is(true));
    }

    @Test
    public void laterScrollPageOfFilterLevelModeScoresWithoutStatistics() {
        Shard shard = new Shard(SearchType.QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());
        valve(filterLevelMode(), shard.threadContext, shard.baseContext).handleSearchContext(shard.searchContext, mock(ThreadPool.class));

        verify(shard.searcher).setSimilarity(any(BooleanSimilarity.class));
        assertThat(shard.query(), instanceOf(ConstantScoreQuery.class));
        verify(shard.searchContext).preProcess(true);
    }

    @Test
    public void laterScrollPageOfFilterLevelModeKeepsTheDeclarationOfItsFirstPage() {
        Shard shard = new Shard(SearchType.QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());
        ReaderContext readerContext = mock(ReaderContext.class);
        when(readerContext.getFromContext(DlsVisibleSubset.SCROLL_CONTEXT_KEY)).thenReturn(Boolean.TRUE);
        when(shard.searchContext.readerContext()).thenReturn(readerContext);

        valve(filterLevelMode(), shard.threadContext, shard.baseContext).handleSearchContext(shard.searchContext, mock(ThreadPool.class));

        verify(shard.searcher, never()).setSimilarity(any());
        assertThat(shard.query(), instanceOf(MatchAllDocsQuery.class));
    }

    @Test
    public void hybridQueryFilterUnderDfsScoresWithoutStatisticsAndKeepsItsQuery() {
        Shard shard = new Shard(SearchType.DFS_QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());
        when(shard.baseContext.isDlsQueryFilterApplied()).thenReturn(true);

        valve(settingOn(), shard.threadContext, shard.baseContext).handleSearchContext(shard.searchContext, mock(ThreadPool.class));

        verify(shard.searcher).setSimilarity(any(BooleanSimilarity.class));
        verify(shard.searchContext, never()).parsedQuery(any(ParsedQuery.class));
    }

    @Test
    public void readerLevelDlsScoresWithoutStatisticsWhenAnAliasHoldsTheDeclaration() {
        Shard shard = new Shard(SearchType.QUERY_THEN_FETCH, VisibleSubsetDeclarations.holdingAnotherDeclaration());
        when(shard.searcher.hasVisibleSubset()).thenReturn(true);

        valve(settingOn(), shard.threadContext, shard.baseContext).handleSearchContext(shard.searchContext, mock(ThreadPool.class));

        verify(shard.searcher).setSimilarity(any(BooleanSimilarity.class));
        assertThat(shard.query(), instanceOf(ConstantScoreQuery.class));
    }

    @Test
    public void readerLevelDlsDeclaresARuleThatHasALuceneFormOnlyAfterARewrite() {
        Shard shard = new Shard(
            SearchType.QUERY_THEN_FETCH,
            VisibleSubsetDeclarations.accepting(),
            QueryBuilders.termsQuery("dept", List.of())
        );

        valve(settingOn(), shard.threadContext, shard.baseContext).handleSearchContext(shard.searchContext, mock(ThreadPool.class));

        assertThat(VisibleSubsetDeclarations.declared(shard.searcher), hasSize(1));
        verify(shard.searcher, never()).setSimilarity(any());
        assertThat(shard.query(), not(instanceOf(ConstantScoreQuery.class)));
    }

    @Test
    public void fetchPhaseDeclaresTheRestrictionForInnerHits() {
        Shard shard = new Shard(SearchType.QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());

        valve(settingOn(), shard.threadContext, shard.baseContext).handleFetchContext(shard.searchContext);

        assertThat(VisibleSubsetDeclarations.declared(shard.searcher), hasSize(1));
        verify(shard.searcher, never()).setSimilarity(any());
    }

    @Test
    public void fetchPhaseUnderDfsScoresInnerHitsWithoutStatistics() {
        Shard shard = new Shard(SearchType.DFS_QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());

        valve(settingOn(), shard.threadContext, shard.baseContext).handleFetchContext(shard.searchContext);

        assertThat(VisibleSubsetDeclarations.declared(shard.searcher), empty());
        verify(shard.searcher).setSimilarity(any(BooleanSimilarity.class));
    }

    @Test
    public void fetchPhaseOfFilterLevelDlsScoresWithoutStatistics() {
        Shard shard = new Shard(SearchType.QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());
        when(shard.baseContext.isDlsDoneOnFilterLevel()).thenReturn(true);

        valve(settingOn(), shard.threadContext, shard.baseContext).handleFetchContext(shard.searchContext);

        assertThat(VisibleSubsetDeclarations.declared(shard.searcher), empty());
        verify(shard.searcher).setSimilarity(any(BooleanSimilarity.class));
    }

    @Test
    public void shardKeepsTheStatisticsOfASearchTheCoordinatingNodeDeclared() {
        for (boolean fetch : new boolean[] { false, true }) {
            Shard shard = new Shard(SearchType.DFS_QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());
            DlsVisibleSubset.markDeclared(shard.threadContext);
            DlsFlsValveImpl valve = valve(settingOn(), shard.threadContext, shard.baseContext);
            if (fetch) {
                valve.handleFetchContext(shard.searchContext);
            } else {
                valve.handleSearchContext(shard.searchContext, mock(ThreadPool.class));
            }
            verify(shard.searcher, never()).setSimilarity(any());
            assertThat(VisibleSubsetDeclarations.declared(shard.searcher), empty());
        }
    }

    @Test
    public void settingOffLeavesTheFetchPhaseUnchanged() {
        Shard shard = new Shard(SearchType.DFS_QUERY_THEN_FETCH, VisibleSubsetDeclarations.accepting());

        valve(
            Settings.builder().put(ConfigConstants.SECURITY_DLS_VISIBLE_SUBSET_STATISTICS, false).build(),
            shard.threadContext,
            shard.baseContext
        ).handleFetchContext(shard.searchContext);

        verify(shard.searcher, never()).setSimilarity(any());
    }

    private static ThreadContext declaredContext() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        DlsVisibleSubset.markDeclared(threadContext);
        return threadContext;
    }

    private static ShardSearchRequest shardRequest(SearchSourceBuilder source, AliasFilter.ScoringMode mode) {
        ShardSearchRequest request = new ShardSearchRequest(new ShardId(INDEX, "_na_", 0), 0L, new AliasFilter(ALIAS, mode, "alias"));
        request.source(source);
        return request;
    }

    private static Settings settingOn() {
        return Settings.builder().put(ConfigConstants.SECURITY_DLS_VISIBLE_SUBSET_STATISTICS, true).build();
    }

    private static Settings filterLevelMode() {
        return Settings.builder().put(settingOn()).put(ConfigConstants.SECURITY_DLS_MODE, "filter_level").build();
    }

    private static DlsFlsValveImpl valve(Settings settings, ThreadContext threadContext, DlsFlsBaseContext baseContext) {
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        @SuppressWarnings("unchecked")
        OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting = mock(OpensearchDynamicSetting.class);
        return new DlsFlsValveImpl(
            settings,
            mock(Client.class),
            mock(ClusterService.class),
            NamedXContentRegistry.EMPTY,
            threadPool,
            baseContext,
            mock(AdminDNs.class),
            mock(ResourcePluginInfo.class),
            resourceSharingEnabledSetting
        );
    }

    /** A shard search by a user whose DLS restricts the index, with no declaration from the coordinating node. */
    private static final class Shard {
        final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        final DlsFlsBaseContext baseContext = mock(DlsFlsBaseContext.class);
        final SearchContext searchContext = mock(SearchContext.class);
        final ContextIndexSearcher searcher;
        private final ParsedQuery[] parsedQuery = { new ParsedQuery(new MatchAllDocsQuery()) };

        Shard(SearchType searchType, ContextIndexSearcher searcher) {
            this(searchType, searcher, QueryBuilders.termQuery("dept", "cardiology"));
        }

        Shard(SearchType searchType, ContextIndexSearcher searcher, QueryBuilder rule) {
            this.searcher = searcher;
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("user"));

            DocumentPrivileges.RenderedDlsQuery rendered = mock(DocumentPrivileges.RenderedDlsQuery.class);
            when(rendered.getQueryBuilder()).thenReturn(rule);
            DlsRestriction restriction = new DlsRestriction(List.of(rendered));
            PrivilegesEvaluationContext privilegesEvaluationContext = mock(PrivilegesEvaluationContext.class);
            DocumentPrivileges documentPrivileges = mock(DocumentPrivileges.class);
            try {
                when(documentPrivileges.getRestriction(privilegesEvaluationContext, INDEX)).thenReturn(restriction);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            DlsFlsProcessedConfig config = mock(DlsFlsProcessedConfig.class);
            when(config.getDocumentPrivileges()).thenReturn(documentPrivileges);
            when(config.getFieldPrivileges()).thenReturn(mock(FieldPrivileges.class));
            when(config.getFieldMasking()).thenReturn(mock(FieldMasking.class));
            when(baseContext.config()).thenReturn(config);
            when(baseContext.getPrivilegesEvaluationContext()).thenReturn(privilegesEvaluationContext);

            IndexMetadata indexMetadata = IndexMetadata.builder(INDEX)
                .settings(Settings.builder().put(IndexMetadata.SETTING_INDEX_VERSION_CREATED.getKey(), Version.CURRENT))
                .numberOfShards(1)
                .numberOfReplicas(0)
                .build();
            IndexShard indexShard = mock(IndexShard.class);
            when(indexShard.indexSettings()).thenReturn(new IndexSettings(indexMetadata, Settings.EMPTY));
            when(indexShard.shardId()).thenReturn(new ShardId(INDEX, "_na_", 0));
            when(searchContext.indexShard()).thenReturn(indexShard);

            QueryShardContext queryShardContext = mock(QueryShardContext.class);
            when(queryShardContext.searcher()).thenReturn(searcher);
            when(queryShardContext.getMapperService()).thenReturn(mock(MapperService.class));
            when(queryShardContext.toQuery(any())).thenReturn(new ParsedQuery(new MatchAllDocsQuery()));
            when(searchContext.getQueryShardContext()).thenReturn(queryShardContext);
            when(searchContext.searcher()).thenReturn(searcher);

            ShardSearchRequest request = mock(ShardSearchRequest.class);
            when(request.searchType()).thenReturn(searchType);
            when(searchContext.request()).thenReturn(request);

            when(searchContext.parsedQuery()).thenAnswer(invocation -> parsedQuery[0]);
            doAnswer(invocation -> {
                parsedQuery[0] = invocation.getArgument(0);
                return searchContext;
            }).when(searchContext).parsedQuery(any(ParsedQuery.class));
        }

        org.apache.lucene.search.Query query() {
            return parsedQuery[0].query();
        }
    }
}
