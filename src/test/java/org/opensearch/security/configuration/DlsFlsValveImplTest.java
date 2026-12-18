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

import java.util.List;
import java.util.Map;

import com.google.common.collect.ImmutableMap;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.lucene.search.BooleanClause;
import org.junit.Test;

import org.opensearch.Version;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.OriginalIndices;
import org.opensearch.action.admin.cluster.shards.ClusterSearchShardsRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.metadata.OptionallyResolvedIndices;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.IndexSettings;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.QueryShardContext;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.index.shard.IndexShard;
import org.opensearch.indices.IndicesService;
import org.opensearch.indices.TermsLookup;
import org.opensearch.search.SearchModule;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.internal.SearchContext;
import org.opensearch.search.startree.StarTreeQueryContext;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.dlsfls.DlsFlsBaseContext;
import org.opensearch.security.privileges.dlsfls.DlsFlsLegacyHeaders;
import org.opensearch.security.privileges.dlsfls.DlsFlsProcessedConfig;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.privileges.dlsfls.FieldPrivileges;
import org.opensearch.security.privileges.dlsfls.IndexToRuleMap;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

public class DlsFlsValveImplTest {

    @Test
    public void validatesConfiguredDlsMode() {
        assertThat(DlsFlsValveImpl.Mode.get(Settings.EMPTY), is(DlsFlsValveImpl.Mode.ADAPTIVE));
        for (DlsFlsValveImpl.Mode mode : DlsFlsValveImpl.Mode.values()) {
            Settings settings = Settings.builder().put(ConfigConstants.SECURITY_DLS_MODE, mode.name()).build();
            assertThat(DlsFlsValveImpl.Mode.get(settings), is(mode));
            Settings lowerCaseSettings = Settings.builder()
                .put(ConfigConstants.SECURITY_DLS_MODE, mode.name().toLowerCase(java.util.Locale.ROOT))
                .build();
            assertThat(DlsFlsValveImpl.Mode.get(lowerCaseSettings), is(mode));
        }
        Settings invalid = Settings.builder().put(ConfigConstants.SECURITY_DLS_MODE, "adptive").build();
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> DlsFlsValveImpl.Mode.SETTING.get(invalid));
        assertThat(error.getMessage().contains(ConfigConstants.SECURITY_DLS_MODE), is(true));
    }

    @Test
    public void appliesDlsFilterToTopLevelHybridQueryInAdaptiveMode() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        when(hybridQuery.getName()).thenReturn("hybrid");
        SearchRequest searchRequest = new SearchRequest().source(SearchSourceBuilder.searchSource().query(hybridQuery));

        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(searchRequest, true, true);

        assertThat(result, is(true));
    }

    @Test
    public void usesFilterLevelDlsForTermLookupQueryInAdaptiveMode() {
        boolean result = DlsFlsValveImpl.shouldUseFilterLevelDlsInAdaptiveMode(true, true);

        assertThat(result, is(true));
    }

    @Test
    public void usesLuceneLevelDlsForRegularQueryInAdaptiveMode() {
        boolean result = DlsFlsValveImpl.shouldUseFilterLevelDlsInAdaptiveMode(true, false);

        assertThat(result, is(false));
    }

    @Test
    public void doesNotUseFilterLevelDlsWithoutDlsRestrictions() {
        boolean result = DlsFlsValveImpl.shouldUseFilterLevelDlsInAdaptiveMode(false, true);

        assertThat(result, is(false));
    }

    @Test
    public void hybridQueryDlsMarkerPreventsValveReentry() throws Exception {
        org.apache.logging.log4j.core.Logger logger = (org.apache.logging.log4j.core.Logger) LogManager.getLogger(DlsFlsValveImpl.class);
        Level previousLevel = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        try {
            assertDlsMarkerPreventsValveReentry(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED);
        } finally {
            logger.setLevel(previousLevel);
        }
    }

    @Test
    public void filterLevelDlsMarkerPreventsValveReentry() throws Exception {
        assertDlsMarkerPreventsValveReentry(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE);
    }

    private static void assertDlsMarkerPreventsValveReentry(String header) throws Exception {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putHeader(header, "true");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("test-user"));
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);

        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        OptionallyResolvedIndices resolved = mock(OptionallyResolvedIndices.class);
        when(context.getAction()).thenReturn("indices:data/read/search[phase/query]");
        SearchRequest request = new SearchRequest();
        // The search request to which the filter-level DLS query was added
        DlsFilterLevelActionHandler.rememberFilterLevelDlsRequest(threadContext, request);
        when(context.getRequest()).thenReturn(request);
        when(context.getResolvedIndices()).thenReturn(resolved);

        DocumentPrivileges documentPrivileges = mock(DocumentPrivileges.class);
        when(documentPrivileges.isUnrestricted(context, resolved)).thenReturn(false);
        FieldPrivileges fieldPrivileges = mock(FieldPrivileges.class);
        when(fieldPrivileges.isUnrestricted(context, resolved)).thenReturn(true);
        FieldMasking fieldMasking = mock(FieldMasking.class);
        when(fieldMasking.isUnrestricted(context, resolved)).thenReturn(true);
        DlsFlsProcessedConfig config = mock(DlsFlsProcessedConfig.class);
        when(config.getDocumentPrivileges()).thenReturn(documentPrivileges);
        when(config.getFieldPrivileges()).thenReturn(fieldPrivileges);
        when(config.getFieldMasking()).thenReturn(fieldMasking);
        DlsFlsBaseContext baseContext = mock(DlsFlsBaseContext.class);
        when(baseContext.config()).thenReturn(config);

        ClusterService clusterService = mock(ClusterService.class);
        @SuppressWarnings("unchecked")
        OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting = mock(OpensearchDynamicSetting.class);
        when(resourceSharingEnabledSetting.getDynamicSettingValue()).thenReturn(false);
        DlsFlsValveImpl valve = new DlsFlsValveImpl(
            Settings.EMPTY,
            mock(Client.class),
            clusterService,
            () -> null,
            NamedXContentRegistry.EMPTY,
            threadPool,
            baseContext,
            mock(AdminDNs.class),
            mock(ResourcePluginInfo.class),
            resourceSharingEnabledSetting
        );

        boolean result = valve.invoke(context, mock(ActionListener.class));

        assertThat(result, is(true));
        verify(clusterService, never()).state();
    }

    @Test
    public void usesLuceneLevelDlsWhenSearchHasNoSourceInAdaptiveMode() {
        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(new SearchRequest(), true, true);

        assertThat(result, is(false));
    }

    @Test
    public void usesLuceneLevelDlsWhenSearchSourceHasNoQueryInAdaptiveMode() {
        SearchRequest searchRequest = new SearchRequest().source(SearchSourceBuilder.searchSource());

        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(searchRequest, true, true);

        assertThat(result, is(false));
    }

    @Test
    public void usesLuceneLevelDlsForNonSearchRequestInAdaptiveMode() {
        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(mock(ActionRequest.class), true, true);

        assertThat(result, is(false));
    }

    @Test
    public void doesNotSelectDlsModeForHybridQueryWithoutDlsRestrictions() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        when(hybridQuery.getName()).thenReturn("hybrid");
        SearchRequest searchRequest = new SearchRequest().source(SearchSourceBuilder.searchSource().query(hybridQuery));

        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(searchRequest, false, true);

        assertThat(result, is(false));
    }

    @Test
    public void doesNotApplyHybridQueryFilterForCrossClusterSearch() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        when(hybridQuery.getName()).thenReturn("hybrid");
        SearchRequest searchRequest = new SearchRequest().source(SearchSourceBuilder.searchSource().query(hybridQuery));

        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(searchRequest, true, false);

        assertThat(result, is(false));
    }

    @Test
    public void doesNotApplyHybridQueryFilterWhenHybridQueryIsNotTopLevel() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        when(hybridQuery.getName()).thenReturn("hybrid");
        BoolQueryBuilder outerQuery = new BoolQueryBuilder().must(hybridQuery);
        SearchRequest searchRequest = new SearchRequest().source(SearchSourceBuilder.searchSource().query(outerQuery));

        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(searchRequest, true, true);

        assertThat(result, is(false));
    }

    @Test
    public void doesNotApplyHybridQueryFilterForParentChildQuery() {
        QueryBuilder parentChildQuery = mock(QueryBuilder.class);
        when(parentChildQuery.getWriteableName()).thenReturn("has_child");
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        when(hybridQuery.getName()).thenReturn("hybrid");
        doAnswer(invocation -> {
            QueryBuilderVisitor visitor = invocation.getArgument(0);
            visitor.accept(parentChildQuery);
            return null;
        }).when(hybridQuery).visit(any(QueryBuilderVisitor.class));
        SearchRequest searchRequest = new SearchRequest().source(SearchSourceBuilder.searchSource().query(hybridQuery));

        boolean result = DlsFlsValveImpl.shouldApplyDlsFilterToHybridQuery(searchRequest, true, true);

        assertThat(result, is(false));
    }

    @Test
    public void appliesHybridQueryDlsOnlyToLocalIndices() {
        ResolvedIndices localIndices = ResolvedIndices.of("index");
        OriginalIndices originalIndices = new OriginalIndices(new String[] { "remote-index" }, IndicesOptions.strictExpandOpen());
        ResolvedIndices remoteIndices = localIndices.withRemoteIndices(Map.of("remote", originalIndices));

        assertThat(DlsFlsValveImpl.isLocalOnlyRequest(localIndices), is(true));
        assertThat(DlsFlsValveImpl.isLocalOnlyRequest(remoteIndices), is(false));
        assertThat(DlsFlsValveImpl.isLocalOnlyRequest(mock(OptionallyResolvedIndices.class)), is(false));
    }

    @Test
    public void routesEligibleHybridQueriesThroughFilterLevelDls() throws Exception {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = QueryBuilders.matchAllQuery();
        QueryBuilder[] filteredSubqueries = new QueryBuilder[1];
        stubHybridQuery(hybridQuery, originalSubquery);
        stubHybridQuery(filteredHybridQuery, filteredSubqueries);
        when(hybridQuery.filter(any(QueryBuilder.class))).thenAnswer(invocation -> {
            filteredSubqueries[0] = originalSubquery.filter(invocation.getArgument(0));
            return filteredHybridQuery;
        });

        invokeAdaptiveDlsValve(hybridQuery, filteredHybridQuery, false);
    }

    @Test
    public void routesHybridTermLookupThroughFilterLevelDls() throws Exception {
        for (String configuredMode : List.of("adaptive", "filter_level")) {
            for (boolean queryLookup : List.of(false, true)) {
                assertHybridFilterLevelRouting(configuredMode, null, queryLookup, false);
            }
        }
    }

    @Test
    public void routesInheritedFilterLevelHybridQuery() throws Exception {
        assertHybridFilterLevelRouting("adaptive", "FILTER_LEVEL", false, false);
    }

    @Test
    public void routesMixedIndexHybridTermLookupThroughFilterLevelDls() throws Exception {
        assertHybridFilterLevelRouting("adaptive", null, true, true);
    }

    private static void assertHybridFilterLevelRouting(String mode, String inheritedMode, boolean queryLookup, boolean mixedIndices)
        throws Exception {
        TermsLookup lookup = queryLookup
            ? new TermsLookup("lookup", null, "tenants", QueryBuilders.termQuery("user", "test-user"))
            : new TermsLookup("lookup", "test-user", "tenants");
        QueryBuilder hybrid = mock(QueryBuilder.class);
        QueryBuilder[] branches = { QueryBuilders.matchAllQuery(), QueryBuilders.termQuery("tag", "search") };
        stubHybridQuery(hybrid, branches);
        when(hybrid.filter(any(QueryBuilder.class))).thenAnswer(invocation -> {
            for (int i = 0; i < branches.length; i++) {
                branches[i] = branches[i].filter(invocation.getArgument(0));
            }
            return hybrid;
        });
        invokeDlsValve(
            hybrid,
            hybrid,
            false,
            Version.CURRENT,
            inheritedMode,
            ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE,
            true,
            false,
            Settings.builder().put(ConfigConstants.SECURITY_DLS_MODE, mode).build(),
            QueryBuilders.termsLookupQuery("tenant", lookup),
            mixedIndices
        );
    }

    @Test
    public void routesStaticHybridRuleThroughExplicitFilterLevelDls() throws Exception {
        QueryBuilder hybrid = mock(QueryBuilder.class);
        QueryBuilder[] branches = { QueryBuilders.matchAllQuery() };
        stubHybridQuery(hybrid, branches);
        when(hybrid.filter(any(QueryBuilder.class))).thenAnswer(invocation -> {
            branches[0] = branches[0].filter(invocation.getArgument(0));
            return hybrid;
        });
        invokeDlsValve(
            hybrid,
            hybrid,
            false,
            Version.CURRENT,
            null,
            ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE,
            true,
            false,
            Settings.builder().put(ConfigConstants.SECURITY_DLS_MODE, "filter_level").build(),
            QueryBuilders.termQuery("tenant", "allowed"),
            false
        );
    }

    @Test
    public void keepsRegularQueriesAtLuceneLevelDls() throws Exception {
        invokeAdaptiveDlsValve(new BoolQueryBuilder(), null, true);
    }

    @Test
    public void leavesHybridQueryUnmodifiedInLuceneLevelMode() throws Exception {
        QueryBuilder hybrid = mock(QueryBuilder.class);
        when(hybrid.getName()).thenReturn("hybrid");
        invokeDlsValve(
            hybrid,
            null,
            true,
            Version.CURRENT,
            null,
            null,
            true,
            false,
            Settings.builder().put(ConfigConstants.SECURITY_DLS_MODE, "lucene_level").build(),
            QueryBuilders.termQuery("tenant", "allowed"),
            false
        );
        verify(hybrid, never()).filter(any(QueryBuilder.class));
    }

    @Test
    public void preparesLegacyHeadersForFilterLevelDls() throws Exception {
        ThreadContext threadContext = invokeAdaptiveDlsValve(
            new BoolQueryBuilder(),
            null,
            false,
            Version.V_2_19_0,
            DlsFlsValveImpl.Mode.FILTER_LEVEL.name(),
            ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE
        );

        assertThat(threadContext.getTransient(DlsFlsLegacyHeaders.TRANSIENT_HEADER), instanceOf(DlsFlsLegacyHeaders.class));
    }

    @Test
    public void doesNotApplyFilterLevelDlsWhenOnlyFlsIsRestricted() throws Exception {
        invokeAdaptiveDlsValve(
            new BoolQueryBuilder(),
            null,
            true,
            Version.CURRENT,
            DlsFlsValveImpl.Mode.FILTER_LEVEL.name(),
            null,
            false,
            true
        );
    }

    private static ThreadContext invokeAdaptiveDlsValve(QueryBuilder query, QueryBuilder expectedQuery, boolean expectedResult)
        throws Exception {
        return invokeAdaptiveDlsValve(
            query,
            expectedQuery,
            expectedResult,
            Version.CURRENT,
            null,
            ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED
        );
    }

    private static ThreadContext invokeAdaptiveDlsValve(
        QueryBuilder query,
        QueryBuilder expectedQuery,
        boolean expectedResult,
        Version minNodeVersion,
        String dlsModeHeader,
        String expectedCompletionHeader
    ) throws Exception {
        return invokeAdaptiveDlsValve(
            query,
            expectedQuery,
            expectedResult,
            minNodeVersion,
            dlsModeHeader,
            expectedCompletionHeader,
            true,
            false
        );
    }

    private static ThreadContext invokeAdaptiveDlsValve(
        QueryBuilder query,
        QueryBuilder expectedQuery,
        boolean expectedResult,
        Version minNodeVersion,
        String dlsModeHeader,
        String expectedCompletionHeader,
        boolean hasDlsRestrictions,
        boolean hasFlsRestrictions
    ) throws Exception {
        return invokeDlsValve(
            query,
            expectedQuery,
            expectedResult,
            minNodeVersion,
            dlsModeHeader,
            expectedCompletionHeader,
            hasDlsRestrictions,
            hasFlsRestrictions,
            Settings.EMPTY,
            new BoolQueryBuilder(),
            false
        );
    }

    private static ThreadContext invokeDlsValve(
        QueryBuilder query,
        QueryBuilder expectedQuery,
        boolean expectedResult,
        Version minNodeVersion,
        String dlsModeHeader,
        String expectedCompletionHeader,
        boolean hasDlsRestrictions,
        boolean hasFlsRestrictions,
        Settings nodeSettings,
        QueryBuilder dlsQuery,
        boolean mixedIndices
    ) throws Exception {
        String index = "index";
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("test-user"));
        if (dlsModeHeader != null) {
            threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_MODE_HEADER, dlsModeHeader);
        }
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);

        SearchRequest searchRequest = new SearchRequest(index).source(SearchSourceBuilder.searchSource().query(query));
        ResolvedIndices resolved = mixedIndices ? ResolvedIndices.of(index, "static-index", "public-index") : ResolvedIndices.of(index);
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        ClusterState clusterState = mock(ClusterState.class);
        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(searchRequest);
        when(context.getResolvedIndices()).thenReturn(resolved);
        when(context.clusterState()).thenReturn(clusterState);
        when(clusterState.metadata()).thenReturn(Metadata.EMPTY_METADATA);

        DocumentPrivileges.RenderedDlsQuery renderedDlsQuery = mock(DocumentPrivileges.RenderedDlsQuery.class);
        when(renderedDlsQuery.getQueryBuilder()).thenReturn(dlsQuery);
        DlsRestriction dlsRestriction = new DlsRestriction(List.of(renderedDlsQuery));
        DocumentPrivileges.RenderedDlsQuery staticRule = mock(DocumentPrivileges.RenderedDlsQuery.class);
        when(staticRule.getQueryBuilder()).thenReturn(QueryBuilders.termQuery("tenant", "static"));
        IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(
            mixedIndices
                ? ImmutableMap.of(
                    index,
                    dlsRestriction,
                    "static-index",
                    new DlsRestriction(List.of(staticRule)),
                    "public-index",
                    DlsRestriction.NONE
                )
                : ImmutableMap.of(index, dlsRestriction)
        );
        DocumentPrivileges documentPrivileges = mock(DocumentPrivileges.class);
        when(documentPrivileges.isUnrestricted(context, resolved)).thenReturn(!hasDlsRestrictions);
        when(documentPrivileges.getRestrictions(context, resolved.local().names(clusterState))).thenReturn(restrictions);
        FieldPrivileges fieldPrivileges = mock(FieldPrivileges.class);
        when(fieldPrivileges.isUnrestricted(context, resolved)).thenReturn(!hasFlsRestrictions);
        when(
            fieldPrivileges.getRestrictions(
                org.mockito.ArgumentMatchers.eq(context),
                org.mockito.ArgumentMatchers.eq(Metadata.EMPTY_METADATA.indices().keySet()),
                org.mockito.ArgumentMatchers.nullable(FieldPrivileges.FlsRule.class)
            )
        ).thenReturn(IndexToRuleMap.unrestricted());
        FieldMasking fieldMasking = mock(FieldMasking.class);
        when(fieldMasking.isUnrestricted(context, resolved)).thenReturn(true);
        when(
            fieldMasking.getRestrictions(
                org.mockito.ArgumentMatchers.eq(context),
                org.mockito.ArgumentMatchers.eq(Metadata.EMPTY_METADATA.indices().keySet()),
                org.mockito.ArgumentMatchers.nullable(FieldMasking.FieldMaskingRule.class)
            )
        ).thenReturn(IndexToRuleMap.unrestricted());
        DlsFlsProcessedConfig config = mock(DlsFlsProcessedConfig.class);
        when(config.getDocumentPrivileges()).thenReturn(documentPrivileges);
        when(config.getFieldPrivileges()).thenReturn(fieldPrivileges);
        when(config.getFieldMasking()).thenReturn(fieldMasking);
        DlsFlsBaseContext baseContext = mock(DlsFlsBaseContext.class);
        when(baseContext.config()).thenReturn(config);

        DiscoveryNodes nodes = mock(DiscoveryNodes.class);
        when(nodes.getMinNodeVersion()).thenReturn(minNodeVersion);
        when(clusterState.nodes()).thenReturn(nodes);
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenReturn(clusterState);
        @SuppressWarnings("unchecked")
        OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting = mock(OpensearchDynamicSetting.class);
        when(resourceSharingEnabledSetting.getDynamicSettingValue()).thenReturn(false);
        Client nodeClient = mock(Client.class);
        IndicesService indicesService = mock(IndicesService.class);
        if (dlsQuery instanceof TermsQueryBuilder termsQuery && termsQuery.termsLookup() != null) {
            DlsLookupTestSupport.stubRewriteContext(indicesService, nodeClient);
            DlsLookupTestSupport.stubLookupResponses(nodeClient, threadContext, termsQuery.termsLookup().query() != null);
        }
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);
        doAnswer(invocation -> {
            if (expectedCompletionHeader != null) {
                assertThat(threadContext.getHeader(expectedCompletionHeader), is("true"));
                String otherHeader = ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE.equals(expectedCompletionHeader)
                    ? ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED
                    : ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE;
                assertThat(threadContext.getHeader(otherHeader), is((String) null));
            }
            return null;
        }).when(nodeClient).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
        DlsFlsValveImpl valve = new DlsFlsValveImpl(
            nodeSettings,
            nodeClient,
            clusterService,
            () -> indicesService,
            NamedXContentRegistry.EMPTY,
            threadPool,
            baseContext,
            mock(AdminDNs.class),
            mock(ResourcePluginInfo.class),
            resourceSharingEnabledSetting
        );

        boolean result = valve.invoke(context, listener);

        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED), is((String) null));
        if (expectedResult) {
            assertThat(searchRequest.source().query(), sameInstance(query));
            verify(nodeClient, never()).search(
                any(SearchRequest.class),
                org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any()
            );
        } else {
            verify(nodeClient).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
            if (expectedQuery != null) {
                assertThat(searchRequest.source().query(), sameInstance(expectedQuery));
            } else {
                assertThat(searchRequest.source().query(), not(sameInstance(query)));
            }
        }
        assertThat(result, is(expectedResult));
        return threadContext;
    }

    @Test
    public void disablesStarTreeBeforeSkippingHybridQueryWrapping() throws Exception {
        String index = "index";
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);

        DlsFlsBaseContext baseContext = mock(DlsFlsBaseContext.class);
        when(baseContext.isDlsQueryFilterApplied()).thenReturn(true);
        PrivilegesEvaluationContext privilegesEvaluationContext = mock(PrivilegesEvaluationContext.class);
        when(baseContext.getPrivilegesEvaluationContext()).thenReturn(privilegesEvaluationContext);

        DlsRestriction dlsRestriction = mock(DlsRestriction.class);
        DocumentPrivileges documentPrivileges = mock(DocumentPrivileges.class);
        when(documentPrivileges.getRestriction(privilegesEvaluationContext, index)).thenReturn(dlsRestriction);
        DlsFlsProcessedConfig config = mock(DlsFlsProcessedConfig.class);
        when(config.getDocumentPrivileges()).thenReturn(documentPrivileges);
        when(config.getFieldPrivileges()).thenReturn(mock(FieldPrivileges.class));
        when(config.getFieldMasking()).thenReturn(mock(FieldMasking.class));
        when(baseContext.config()).thenReturn(config);

        SearchContext searchContext = mock(SearchContext.class);
        IndexMetadata indexMetadata = IndexMetadata.builder(index)
            .settings(Settings.builder().put(IndexMetadata.SETTING_INDEX_VERSION_CREATED.getKey(), Version.CURRENT))
            .numberOfShards(1)
            .numberOfReplicas(0)
            .build();
        IndexSettings indexSettings = new IndexSettings(indexMetadata, Settings.EMPTY);
        IndexShard indexShard = mock(IndexShard.class);
        when(indexShard.indexSettings()).thenReturn(indexSettings);
        when(searchContext.indexShard()).thenReturn(indexShard);
        QueryShardContext queryShardContext = mock(QueryShardContext.class);
        when(queryShardContext.getStarTreeQueryContext()).thenReturn(mock(StarTreeQueryContext.class));
        when(searchContext.getQueryShardContext()).thenReturn(queryShardContext);

        ClusterService clusterService = mock(ClusterService.class);
        @SuppressWarnings("unchecked")
        OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting = mock(OpensearchDynamicSetting.class);
        DlsFlsValveImpl valve = new DlsFlsValveImpl(
            Settings.EMPTY,
            mock(Client.class),
            clusterService,
            () -> null,
            NamedXContentRegistry.EMPTY,
            threadPool,
            baseContext,
            mock(AdminDNs.class),
            mock(ResourcePluginInfo.class),
            resourceSharingEnabledSetting
        );

        valve.handleSearchContext(searchContext, threadPool);

        verify(queryShardContext).setStarTreeQueryContext(null);
        verify(dlsRestriction, never()).toQuery(any());
    }

    private static void stubHybridQuery(QueryBuilder hybridQuery, QueryBuilder... subqueries) {
        when(hybridQuery.getName()).thenReturn("hybrid");
        doAnswer(invocation -> {
            QueryBuilderVisitor visitor = invocation.getArgument(0);
            visitor.accept(hybridQuery);
            QueryBuilderVisitor subqueryVisitor = visitor.getChildVisitor(BooleanClause.Occur.MUST);
            for (QueryBuilder subquery : subqueries) {
                subquery.visit(subqueryVisitor);
            }
            return null;
        }).when(hybridQuery).visit(any(QueryBuilderVisitor.class));
    }

    @Test
    public void filterLevelDlsMarkerIsOnlyCoveredForSearchActions() {
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls("indices:data/read/search"), is(true));
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls("indices:data/read/search[phase/query]"), is(true));
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls("indices:admin/shards/search_shards"), is(true));
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls("indices:data/read/get"), is(false));
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls("indices:data/read/get[s]"), is(false));
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls("indices:data/read/mget[shard][s]"), is(false));
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls("indices:data/read/mtv[shard]"), is(false));
        assertThat(DlsFlsBaseContext.isCoveredByFilterLevelDls(null), is(false));
    }

    private static final class ValveFixture {
        final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        final Client nodeClient = mock(Client.class);
        final PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        final DlsFlsValveImpl valve;
        final ActionListener<Object> listener;
        final QueryBuilder dlsQuery = QueryBuilders.termQuery("tenant", "allowed");

        ValveFixture(String action, ActionRequest request, String index) throws Exception {
            this(action, request, index, true, false);
        }

        @SuppressWarnings("unchecked")
        ValveFixture(String action, ActionRequest request, String index, boolean hasDlsRestrictions, boolean hasFlsRestrictions)
            throws Exception {
            ThreadPool threadPool = mock(ThreadPool.class);
            when(threadPool.getThreadContext()).thenReturn(threadContext);
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("test-user"));

            ResolvedIndices resolved = ResolvedIndices.of(index);
            ClusterState clusterState = mock(ClusterState.class);
            when(clusterState.metadata()).thenReturn(Metadata.builder().build());
            DiscoveryNodes nodes = mock(DiscoveryNodes.class);
            when(nodes.getMinNodeVersion()).thenReturn(Version.CURRENT);
            when(clusterState.nodes()).thenReturn(nodes);
            ClusterService clusterService = mock(ClusterService.class);
            when(clusterService.state()).thenReturn(clusterState);

            when(context.getAction()).thenReturn(action);
            when(context.getRequest()).thenReturn(request);
            when(context.getResolvedIndices()).thenReturn(resolved);
            when(context.clusterState()).thenReturn(clusterState);

            DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
            when(rule.getQueryBuilder()).thenReturn(dlsQuery);
            DocumentPrivileges documentPrivileges = mock(DocumentPrivileges.class);
            when(documentPrivileges.isUnrestricted(context, resolved)).thenReturn(!hasDlsRestrictions);
            when(documentPrivileges.getRestrictions(eq(context), any())).thenReturn(
                new IndexToRuleMap<>(ImmutableMap.of(index, new DlsRestriction(List.of(rule))))
            );
            FieldPrivileges fieldPrivileges = mock(FieldPrivileges.class);
            when(fieldPrivileges.isUnrestricted(context, resolved)).thenReturn(!hasFlsRestrictions);
            FieldMasking fieldMasking = mock(FieldMasking.class);
            when(fieldMasking.isUnrestricted(context, resolved)).thenReturn(true);
            DlsFlsProcessedConfig config = mock(DlsFlsProcessedConfig.class);
            when(config.getDocumentPrivileges()).thenReturn(documentPrivileges);
            when(config.getFieldPrivileges()).thenReturn(fieldPrivileges);
            when(config.getFieldMasking()).thenReturn(fieldMasking);
            DlsFlsBaseContext baseContext = mock(DlsFlsBaseContext.class);
            when(baseContext.config()).thenReturn(config);

            OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting = mock(OpensearchDynamicSetting.class);
            when(resourceSharingEnabledSetting.getDynamicSettingValue()).thenReturn(false);
            this.listener = mock(ActionListener.class);
            this.valve = new DlsFlsValveImpl(
                Settings.EMPTY,
                nodeClient,
                clusterService,
                () -> null,
                NamedXContentRegistry.EMPTY,
                threadPool,
                baseContext,
                mock(AdminDNs.class),
                mock(ResourcePluginInfo.class),
                resourceSharingEnabledSetting
            );
        }
    }

    @Test
    public void searchIssuedBySearchWithFilterLevelDlsGetsDlsQuery() throws Exception {
        SearchRequest request = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery()));
        ValveFixture fixture = new ValveFixture("indices:data/read/search", request, "index");
        fixture.threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");
        // The search request to which the filter-level DLS query was added is another request
        DlsFilterLevelActionHandler.rememberFilterLevelDlsRequest(fixture.threadContext, new SearchRequest("other"));

        assertThat(fixture.valve.invoke(fixture.context, fixture.listener), is(true));

        verify(fixture.listener, never()).onFailure(any());
        verifyNoInteractions(fixture.nodeClient);
        BoolQueryBuilder query = (BoolQueryBuilder) request.source().query();
        assertThat(query.should(), contains(fixture.dlsQuery));
        assertThat(query.must(), contains(QueryBuilders.matchAllQuery()));
    }

    @Test
    public void getRequestIgnoresFilterLevelDlsMarker() throws Exception {
        GetRequest request = new GetRequest("index", "1").realtime(true);
        ValveFixture fixture = new ValveFixture("indices:data/read/get", request, "index");
        fixture.threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");

        assertThat(fixture.valve.invoke(fixture.context, fixture.listener), is(true));

        // The marker belongs to the search which issued the request; DLS is evaluated for the request on its own
        assertThat(request.realtime(), is(false));
        verifyNoInteractions(fixture.nodeClient);
    }

    @Test
    public void lookupDocumentOfDlsRuleSkipsDlsHandling() throws Exception {
        GetRequest request = new GetRequest("lookup", "alice").realtime(true);
        ValveFixture fixture = new ValveFixture("indices:data/read/get", request, "lookup");
        DocumentAllowList allowList = new DocumentAllowList();
        allowList.add("lookup", "alice");
        allowList.applyTo(fixture.threadContext);

        assertThat(fixture.valve.invoke(fixture.context, fixture.listener), is(true));

        // The shard reader lifts DLS and FLS for this request, so nothing else is applied
        assertThat(request.realtime(), is(true));
        verifyNoInteractions(fixture.nodeClient);
    }

    @Test
    public void otherDocumentOfLookupIndexIsNotSkipped() throws Exception {
        GetRequest request = new GetRequest("lookup", "bob").realtime(true);
        ValveFixture fixture = new ValveFixture("indices:data/read/get", request, "lookup");
        DocumentAllowList allowList = new DocumentAllowList();
        allowList.add("lookup", "alice");
        allowList.applyTo(fixture.threadContext);

        assertThat(fixture.valve.invoke(fixture.context, fixture.listener), is(true));

        assertThat(request.realtime(), is(false));
    }

    @Test
    public void searchIssuedBySearchWithoutDlsRestrictionsIsLeftAlone() throws Exception {
        SearchRequest request = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery()));
        QueryBuilder query = request.source().query();
        // Only FLS is restricted
        ValveFixture fixture = new ValveFixture("indices:data/read/search", request, "index", false, true);
        fixture.threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");
        DlsFilterLevelActionHandler.rememberFilterLevelDlsRequest(fixture.threadContext, new SearchRequest("other"));

        assertThat(fixture.valve.invoke(fixture.context, fixture.listener), is(true));

        assertThat(request.source().query(), sameInstance(query));
        verifyNoInteractions(fixture.nodeClient);
    }

    @Test
    public void clusterSearchShardsRequestUnderMarkerIsLeftAlone() throws Exception {
        ClusterSearchShardsRequest request = new ClusterSearchShardsRequest("index");
        ValveFixture fixture = new ValveFixture("indices:admin/shards/search_shards", request, "index");
        fixture.threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");

        assertThat(fixture.valve.invoke(fixture.context, fixture.listener), is(true));

        verify(fixture.listener, never()).onFailure(any());
        verifyNoInteractions(fixture.nodeClient);
    }

    @Test
    public void getRequestIgnoresHybridQueryMarker() throws Exception {
        GetRequest request = new GetRequest("index", "1").realtime(true);
        ValveFixture fixture = new ValveFixture("indices:data/read/get", request, "index");
        fixture.threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED, "true");

        assertThat(fixture.valve.invoke(fixture.context, fixture.listener), is(true));

        assertThat(request.realtime(), is(false));
        verifyNoInteractions(fixture.nodeClient);
    }

    @Test
    public void internalSearchOnResourceIndexGetsFilterLevelDls() throws Exception {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        // No user in the thread context: a system request
        threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, new User("alice"));
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        SearchRequest request = new SearchRequest("resource-index").source(
            SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery())
        );
        ClusterState clusterState = mock(ClusterState.class);
        when(clusterState.metadata()).thenReturn(Metadata.builder().build());
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenReturn(clusterState);
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(request);
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("resource-index"));
        when(context.clusterState()).thenReturn(clusterState);
        ResourcePluginInfo resourcePluginInfo = mock(ResourcePluginInfo.class);
        when(resourcePluginInfo.getResourceIndicesForProtectedTypes()).thenReturn(java.util.Set.of("resource-index"));
        @SuppressWarnings("unchecked")
        OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting = mock(OpensearchDynamicSetting.class);
        when(resourceSharingEnabledSetting.getDynamicSettingValue()).thenReturn(true);
        Client nodeClient = mock(Client.class);
        DlsFlsValveImpl valve = new DlsFlsValveImpl(
            Settings.EMPTY,
            nodeClient,
            clusterService,
            () -> null,
            new NamedXContentRegistry(new SearchModule(Settings.EMPTY, List.of()).getNamedXContents()),
            threadPool,
            mock(DlsFlsBaseContext.class),
            mock(AdminDNs.class),
            resourcePluginInfo,
            resourceSharingEnabledSetting
        );
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        assertThat(valve.invoke(context, listener), is(false));

        verify(listener, never()).onFailure(any());
        verify(nodeClient).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
        BoolQueryBuilder query = (BoolQueryBuilder) request.source().query();
        assertThat(query.must(), contains(QueryBuilders.matchAllQuery()));
    }
}
