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
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import com.google.common.collect.ImmutableMap;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.lucene.search.BooleanClause;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.admin.cluster.shards.ClusterSearchShardsRequest;
import org.opensearch.action.get.GetAction;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.termvectors.TermVectorsRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.ConstantScoreQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilderVisitor;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.indices.IndicesService;
import org.opensearch.indices.TermsLookup;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.suggest.SuggestBuilder;
import org.opensearch.search.suggest.term.TermSuggestionBuilder;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.privileges.dlsfls.IndexToRuleMap;
import org.opensearch.security.queries.QueryBuilderTraverser;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.tasks.Task;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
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
import static org.mockito.Mockito.when;

public class DlsFilterLevelActionHandlerTest {

    @Test
    public void appliesDlsAsFilterToTopLevelHybridQuery() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = QueryBuilders.boolQuery().must(QueryBuilders.matchAllQuery());
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(hybridQuery));
        assertThat(dlsQuery.must(), empty());
        assertThat(dlsQuery.should(), hasSize(1));
        verify(hybridQuery).filter(dlsQuery);
    }

    @Test
    public void preservesImplicitMinimumShouldMatchWhenFilteringHybridBoolSubquery() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder originalSubquery = QueryBuilders.boolQuery().should(QueryBuilders.termQuery("signal", "first"));
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(originalSubquery.minimumShouldMatch(), is("1"));
        assertThat(originalSubquery.filter(), contains(sameInstance(dlsQuery)));
    }

    @Test
    public void preservesConstantScoreHybridSubqueryWhenFiltering() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        ConstantScoreQueryBuilder originalSubquery = QueryBuilders.constantScoreQuery(QueryBuilders.termQuery("signal", "first"));
        originalSubquery.boost(2.0f);
        originalSubquery.queryName("original-constant-score");
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        ConstantScoreQueryBuilder filteredSubquery = (ConstantScoreQueryBuilder) subqueries[0];
        BoolQueryBuilder filteredInnerQuery = (BoolQueryBuilder) filteredSubquery.innerQuery();
        assertThat(filteredSubquery.boost(), is(2.0f));
        assertThat(filteredSubquery.queryName(), is("original-constant-score"));
        assertThat(filteredInnerQuery.must(), contains(sameInstance(originalSubquery.innerQuery())));
        assertThat(filteredInnerQuery.filter(), contains(sameInstance(dlsQuery)));
    }

    @Test
    public void acceptsHybridSubqueryThatAppliesFilterInPlace() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        QueryBuilder[] embeddedFilter = { null };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubFilterAwareQuery(originalSubquery, "neural", () -> embeddedFilter[0]);
        when(originalSubquery.filter(dlsQuery)).thenAnswer(invocation -> {
            embeddedFilter[0] = dlsQuery;
            return originalSubquery;
        });
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(hybridQuery));
        verify(originalSubquery).filter(dlsQuery);
    }

    @Test
    public void failsClosedWhenNeuralFilterIsNotStored() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubFilterAwareQuery(originalSubquery, "neural", () -> null);
        when(originalSubquery.filter(dlsQuery)).thenReturn(originalSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
    }

    @Test
    public void failsClosedWhenNeuralFilterIsNotExposedByVisitor() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder neuralQuery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { neuralQuery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubDirectSubquery(neuralQuery);
        when(neuralQuery.getName()).thenReturn("neural");
        when(neuralQuery.filter(dlsQuery)).thenReturn(neuralQuery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = neuralQuery.filter(dlsQuery);
            return hybridQuery;
        });

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void preservesImplicitMinimumShouldMatchInNeuralFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        BoolQueryBuilder neuralFilter = QueryBuilders.boolQuery().should(QueryBuilders.termQuery("signal", "first"));
        QueryBuilder[] subqueries = { originalSubquery };
        QueryBuilder[] embeddedFilter = { neuralFilter };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubFilterAwareQuery(originalSubquery, "neural", () -> embeddedFilter[0]);
        when(originalSubquery.filter(dlsQuery)).thenAnswer(invocation -> {
            embeddedFilter[0] = embeddedFilter[0].filter(dlsQuery);
            return originalSubquery;
        });
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(neuralFilter.minimumShouldMatch(), is("1"));
        assertThat(neuralFilter.filter(), contains(sameInstance(dlsQuery)));
    }

    @Test
    public void preservesConstantScoreMetadataInNeuralFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        ConstantScoreQueryBuilder originalFilter = QueryBuilders.constantScoreQuery(QueryBuilders.termQuery("signal", "first"));
        originalFilter.boost(2.0f);
        originalFilter.queryName("named-neural-filter");
        QueryBuilder[] subqueries = { originalSubquery };
        QueryBuilder[] embeddedFilter = { originalFilter };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubFilterAwareQuery(originalSubquery, "neural", () -> embeddedFilter[0]);
        when(originalSubquery.filter(dlsQuery)).thenAnswer(invocation -> {
            embeddedFilter[0] = embeddedFilter[0].filter(dlsQuery);
            return originalSubquery;
        });
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        ConstantScoreQueryBuilder filteredEmbeddedFilter = (ConstantScoreQueryBuilder) embeddedFilter[0];
        assertThat(filteredEmbeddedFilter.boost(), is(2.0f));
        assertThat(filteredEmbeddedFilter.queryName(), is("named-neural-filter"));
    }

    @Test
    public void acceptsNeuralSparseHybridSubqueryWithDefaultFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        BoolQueryBuilder filteredSubquery = QueryBuilders.boolQuery().must(originalSubquery).filter(dlsQuery);
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        doAnswer(invocation -> {
            invocation.<QueryBuilderVisitor>getArgument(0).accept(originalSubquery);
            return null;
        }).when(originalSubquery).visit(any(QueryBuilderVisitor.class));
        when(originalSubquery.getName()).thenReturn("neural_sparse");
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(hybridQuery));
        verify(originalSubquery).filter(dlsQuery);
    }

    @Test
    public void acceptsKnnHybridSubqueryWithFilterCopy() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder filteredSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, null);
        stubKnnQuery(filteredSubquery, dlsQuery);
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(hybridQuery));
        verify(originalSubquery).filter(dlsQuery);
    }

    @Test
    public void acceptsKnnHybridSubqueryWithStructuralFallback() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        BoolQueryBuilder filteredSubquery = QueryBuilders.boolQuery().must(originalSubquery).filter(dlsQuery);
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, null);
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void acceptsKnnStructuralFallbackWithExistingFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        ConstantScoreQueryBuilder originalFilter = QueryBuilders.constantScoreQuery(QueryBuilders.termQuery("signal", "first"));
        originalFilter.boost(2.0f);
        originalFilter.queryName("named-knn-filter");
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        BoolQueryBuilder filteredSubquery = QueryBuilders.boolQuery().must(originalSubquery).filter(dlsQuery);
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, originalFilter);
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(hybridQuery));
        assertThat(originalFilter.boost(), is(2.0f));
        assertThat(originalFilter.queryName(), is("named-knn-filter"));
    }

    @Test
    public void acceptsMultipleKnnHybridSubqueries() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder firstOriginal = mock(QueryBuilder.class);
        QueryBuilder secondOriginal = mock(QueryBuilder.class);
        QueryBuilder firstFiltered = mock(QueryBuilder.class);
        QueryBuilder secondFiltered = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { firstOriginal, secondOriginal };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(firstOriginal, null);
        stubKnnQuery(secondOriginal, null);
        stubKnnQuery(firstFiltered, dlsQuery);
        stubKnnQuery(secondFiltered, dlsQuery);
        when(firstOriginal.filter(dlsQuery)).thenReturn(firstFiltered);
        when(secondOriginal.filter(dlsQuery)).thenReturn(secondFiltered);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = firstOriginal.filter(dlsQuery);
            subqueries[1] = secondOriginal.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenKnnFilterIsNotStored() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder filteredSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, null);
        stubKnnQuery(filteredSubquery, null);
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
    }

    @Test
    public void failsClosedWhenFilteredCopyChangesQueryType() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder filteredSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, null);
        stubFilterAwareQuery(filteredSubquery, "neural", () -> dlsQuery);
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
    }

    @Test
    public void preservesKnnQueryMetadata() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder filteredSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, null);
        stubKnnQuery(filteredSubquery, dlsQuery);
        when(originalSubquery.boost()).thenReturn(2.0f);
        when(originalSubquery.queryName()).thenReturn("named-knn");
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        verify(filteredSubquery).boost(2.0f);
        verify(filteredSubquery).queryName("named-knn");
    }

    @Test
    public void preservesConstantScoreMetadataInKnnFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder filteredSubquery = mock(QueryBuilder.class);
        ConstantScoreQueryBuilder originalFilter = QueryBuilders.constantScoreQuery(QueryBuilders.termQuery("signal", "first"));
        originalFilter.boost(2.0f);
        originalFilter.queryName("named-knn-filter");
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        QueryBuilder filteredEmbeddedFilter = originalFilter.filter(dlsQuery);
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, originalFilter);
        stubKnnQuery(filteredSubquery, filteredEmbeddedFilter);
        when(originalSubquery.filter(dlsQuery)).thenReturn(filteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        ConstantScoreQueryBuilder constantScoreFilter = (ConstantScoreQueryBuilder) filteredEmbeddedFilter;
        assertThat(constantScoreFilter.boost(), is(2.0f));
        assertThat(constantScoreFilter.queryName(), is("named-knn-filter"));
    }

    @Test
    public void preservesConstantScoreMetadataInPlaceKnnFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        ConstantScoreQueryBuilder originalFilter = QueryBuilders.constantScoreQuery(QueryBuilders.termQuery("signal", "first"));
        originalFilter.boost(2.0f);
        originalFilter.queryName("named-knn-filter");
        QueryBuilder[] subqueries = { originalSubquery };
        QueryBuilder[] embeddedFilter = { originalFilter };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubFilterAwareQuery(originalSubquery, "knn", () -> embeddedFilter[0]);
        when(originalSubquery.boost()).thenReturn(1.0f);
        when(originalSubquery.filter(dlsQuery)).thenAnswer(invocation -> {
            embeddedFilter[0] = embeddedFilter[0].filter(dlsQuery);
            return originalSubquery;
        });
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        ConstantScoreQueryBuilder filteredEmbeddedFilter = (ConstantScoreQueryBuilder) embeddedFilter[0];
        assertThat(filteredEmbeddedFilter.boost(), is(2.0f));
        assertThat(filteredEmbeddedFilter.queryName(), is("named-knn-filter"));
    }

    @Test
    public void preservesMetadataOrderForEqualKnnSubqueries() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder firstOriginal = mock(QueryBuilder.class);
        QueryBuilder secondOriginal = mock(QueryBuilder.class);
        QueryBuilder firstFiltered = mock(QueryBuilder.class);
        QueryBuilder secondFiltered = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { firstOriginal, secondOriginal };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(firstOriginal, null);
        stubKnnQuery(secondOriginal, null);
        stubKnnQuery(firstFiltered, dlsQuery);
        stubKnnQuery(secondFiltered, dlsQuery);
        when(firstOriginal.boost()).thenReturn(2.0f);
        when(firstOriginal.queryName()).thenReturn("first-knn");
        when(secondOriginal.boost()).thenReturn(3.0f);
        when(secondOriginal.queryName()).thenReturn("second-knn");
        when(firstOriginal.filter(dlsQuery)).thenReturn(firstFiltered);
        when(secondOriginal.filter(dlsQuery)).thenReturn(secondFiltered);
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = firstOriginal.filter(dlsQuery);
            subqueries[1] = secondOriginal.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        verify(firstFiltered).boost(2.0f);
        verify(firstFiltered).queryName("first-knn");
        verify(secondFiltered).boost(3.0f);
        verify(secondFiltered).queryName("second-knn");
    }

    @Test
    public void preservesImplicitMinimumShouldMatchInKnnFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = mock(QueryBuilder.class);
        QueryBuilder filteredSubquery = mock(QueryBuilder.class);
        BoolQueryBuilder knnFilter = QueryBuilders.boolQuery().should(QueryBuilders.termQuery("signal", "first"));
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubKnnQuery(originalSubquery, knnFilter);
        stubKnnQuery(filteredSubquery, knnFilter);
        when(originalSubquery.filter(dlsQuery)).thenAnswer(invocation -> {
            knnFilter.filter(dlsQuery);
            return filteredSubquery;
        });
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = originalSubquery.filter(dlsQuery);
            return hybridQuery;
        });

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(knnFilter.minimumShouldMatch(), is("1"));
        assertThat(knnFilter.filter(), contains(sameInstance(dlsQuery)));
    }

    @Test
    public void failsClosedWhenKnnFilterDoesNotMatchOriginalSubquery() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = QueryBuilders.termQuery("signal", "original");
        QueryBuilder filteredSubquery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { originalSubquery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubDirectSubquery(filteredSubquery);
        when(filteredSubquery.getName()).thenReturn("knn");
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = filteredSubquery;
            return hybridQuery;
        });

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void usesQueryReturnedByHybridFilter() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        QueryBuilder firstSubquery = QueryBuilders.termQuery("signal", "first");
        QueryBuilder secondSubquery = QueryBuilders.termQuery("signal", "second");
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, firstSubquery, secondSubquery);
        stubHybridQuery(filteredHybridQuery, firstSubquery.filter(dlsQuery), secondSubquery.filter(dlsQuery));
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(filteredHybridQuery));
        verify(hybridQuery).filter(dlsQuery);
    }

    @Test
    public void acceptsFilteredHybridSubqueriesInDifferentOrder() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        QueryBuilder firstSubquery = QueryBuilders.termQuery("signal", "first");
        QueryBuilder secondSubquery = QueryBuilders.termQuery("signal", "second");
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, firstSubquery, secondSubquery);
        stubHybridQuery(filteredHybridQuery, secondSubquery.filter(dlsQuery), firstSubquery.filter(dlsQuery));
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(filteredHybridQuery));
    }

    @Test
    public void acceptsEqualHybridSubqueriesInDifferentOrder() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        QueryBuilder firstSubquery = QueryBuilders.termQuery("signal", "same");
        QueryBuilder secondSubquery = QueryBuilders.termQuery("signal", "same");
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        assertThat(firstSubquery, not(sameInstance(secondSubquery)));
        assertThat(firstSubquery, is(secondSubquery));
        stubHybridQuery(hybridQuery, firstSubquery, secondSubquery);
        stubHybridQuery(filteredHybridQuery, secondSubquery.filter(dlsQuery), firstSubquery.filter(dlsQuery));
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(filteredHybridQuery));
    }

    @Test
    public void acceptsSameHybridSubqueryInstanceTwice() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = QueryBuilders.termQuery("signal", "same");
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, originalSubquery, originalSubquery);
        stubHybridQuery(filteredHybridQuery, originalSubquery.filter(dlsQuery), originalSubquery.filter(dlsQuery));
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(filteredHybridQuery));
    }

    @Test
    public void failsClosedWhenHybridFilterDoesNotReachEverySubquery() {
        QueryBuilder firstSubquery = QueryBuilders.termQuery("signal", "first");
        QueryBuilder secondSubquery = QueryBuilders.termQuery("signal", "second");
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, firstSubquery, secondSubquery);
        stubHybridQuery(filteredHybridQuery, firstSubquery.filter(dlsQuery), secondSubquery);
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridFilterDropsSubquery() {
        QueryBuilder firstSubquery = QueryBuilders.termQuery("signal", "first");
        QueryBuilder secondSubquery = QueryBuilders.termQuery("signal", "second");
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, firstSubquery, secondSubquery);
        stubHybridQuery(filteredHybridQuery, firstSubquery.filter(dlsQuery));
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridFilterDuplicatesOneSubquery() {
        QueryBuilder firstSubquery = QueryBuilders.termQuery("signal", "first");
        QueryBuilder secondSubquery = QueryBuilders.termQuery("signal", "second");
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, firstSubquery, secondSubquery);
        stubHybridQuery(filteredHybridQuery, firstSubquery.filter(dlsQuery), firstSubquery.filter(dlsQuery));
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridFilterMergesOriginalSubqueries() {
        QueryBuilder firstSubquery = QueryBuilders.termQuery("signal", "first");
        QueryBuilder secondSubquery = QueryBuilders.termQuery("signal", "second");
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        BoolQueryBuilder mergedSubquery = QueryBuilders.boolQuery().must(firstSubquery).must(secondSubquery).filter(dlsQuery);
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, firstSubquery, secondSubquery);
        stubHybridQuery(filteredHybridQuery, mergedSubquery, firstSubquery.filter(dlsQuery));
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridNameDoesNotExposeSubqueries() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        when(hybridQuery.getName()).thenReturn("hybrid");

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query does not expose subqueries for DLS verification"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
        verify(hybridQuery, never()).filter(dlsQuery);
    }

    @Test
    public void failsClosedWhenHybridFilterIsOnlyOptional() {
        QueryBuilder originalSubquery = QueryBuilders.matchAllQuery();
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        BoolQueryBuilder unsafeFilteredSubquery = QueryBuilders.boolQuery().should(originalSubquery).should(dlsQuery);
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, originalSubquery);
        stubHybridQuery(filteredHybridQuery, unsafeFilteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridFilterUsesDifferentFilter() {
        QueryBuilder originalSubquery = QueryBuilders.matchAllQuery();
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        BoolQueryBuilder wrongFilteredSubquery = QueryBuilders.boolQuery()
            .must(originalSubquery)
            .filter(QueryBuilders.termQuery("tenant", "other"));
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, originalSubquery);
        stubHybridQuery(filteredHybridQuery, wrongFilteredSubquery);
        when(hybridQuery.filter(dlsQuery)).thenReturn(filteredHybridQuery);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query did not apply the DLS filter to every subquery"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridFilterReturnsNull() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, QueryBuilders.matchAllQuery());
        when(hybridQuery.filter(dlsQuery)).thenReturn(null);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query returned no query after applying the DLS filter"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridFilterReturnsNonHybridQuery() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder nonHybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, QueryBuilders.matchAllQuery());
        when(nonHybridQuery.getName()).thenReturn("bool");
        when(hybridQuery.filter(dlsQuery)).thenReturn(nonHybridQuery);

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Hybrid query was not preserved after applying the DLS filter"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void reportsHybridFilterFailureToActionListener() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        stubHybridQuery(hybridQuery, QueryBuilders.matchAllQuery());
        when(hybridQuery.filter(dlsQuery)).thenReturn(null);

        boolean applied = DlsFilterLevelActionHandler.tryApplyFilterLevelDls(searchSource, dlsQuery, true, listener);

        assertThat(applied, is(false));
        verify(listener).onFailure(
            org.mockito.ArgumentMatchers.argThat(
                exception -> exception instanceof OpenSearchSecurityException
                    && exception.getMessage().equals("Hybrid query returned no query after applying the DLS filter")
            )
        );
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void wrapsUnexpectedHybridFilterFailureForActionListener() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);
        IllegalStateException failure = new IllegalStateException("filter failed");
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        stubHybridQuery(hybridQuery, QueryBuilders.matchAllQuery());
        when(hybridQuery.filter(dlsQuery)).thenThrow(failure);

        boolean applied = DlsFilterLevelActionHandler.tryApplyFilterLevelDls(searchSource, dlsQuery, true, listener);

        assertThat(applied, is(false));
        verify(listener).onFailure(
            org.mockito.ArgumentMatchers.argThat(
                exception -> exception instanceof OpenSearchSecurityException
                    && exception.getMessage().equals("Unable to apply filter-level DLS")
                    && exception.getCause() == failure
            )
        );
        assertThat(searchSource.query(), sameInstance(hybridQuery));
    }

    @Test
    public void failsClosedWhenHybridQueryContainsParentChildClause() {
        QueryBuilder parentChildQuery = mock(QueryBuilder.class);
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        when(parentChildQuery.getWriteableName()).thenReturn("has_child");
        when(hybridQuery.getName()).thenReturn("hybrid");
        doAnswer(invocation -> {
            QueryBuilderVisitor visitor = invocation.getArgument(0);
            visitor.accept(hybridQuery);
            visitor.getChildVisitor(BooleanClause.Occur.MUST).accept(parentChildQuery);
            return null;
        }).when(hybridQuery).visit(any(QueryBuilderVisitor.class));

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Unable to handle filter level DLS for hybrid queries with parent or child clauses"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
        verify(hybridQuery, never()).filter(dlsQuery);
    }

    @Test
    public void failsClosedWhenNeuralFilterContainsParentChildClause() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder neuralQuery = mock(QueryBuilder.class);
        QueryBuilder parentChildQuery = mock(QueryBuilder.class);
        QueryBuilder[] subqueries = { neuralQuery };
        QueryBuilder[] embeddedFilter = { parentChildQuery };
        BoolQueryBuilder dlsQuery = createDlsQuery();
        BoolQueryBuilder filteredEmbeddedQuery = QueryBuilders.boolQuery().must(parentChildQuery).filter(dlsQuery);
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        stubHybridQuery(hybridQuery, subqueries);
        stubDirectSubquery(parentChildQuery);
        stubFilterAwareQuery(neuralQuery, "neural", () -> embeddedFilter[0]);
        when(parentChildQuery.getWriteableName()).thenReturn("has_child");
        when(parentChildQuery.filter(dlsQuery)).thenReturn(filteredEmbeddedQuery);
        when(neuralQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            embeddedFilter[0] = parentChildQuery.filter(dlsQuery);
            return neuralQuery;
        });
        when(hybridQuery.filter(dlsQuery)).thenAnswer(invocation -> {
            subqueries[0] = neuralQuery.filter(dlsQuery);
            return hybridQuery;
        });

        OpenSearchSecurityException exception = assertThrows(
            OpenSearchSecurityException.class,
            () -> DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true)
        );

        assertThat(exception.getMessage(), is("Unable to handle filter level DLS for hybrid queries with parent or child clauses"));
        assertThat(searchSource.query(), sameInstance(hybridQuery));
        verify(hybridQuery, never()).filter(dlsQuery);
    }

    @Test
    public void wrapsNonHybridQueryWithDlsQuery() {
        QueryBuilder originalQuery = QueryBuilders.matchAllQuery();
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(originalQuery);

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, false);

        assertThat(searchSource.query(), sameInstance(dlsQuery));
        assertThat(dlsQuery.must(), contains(sameInstance(originalQuery)));
        assertThat(dlsQuery.should(), hasSize(1));
    }

    @Test
    public void wrapsNonHybridQueryEvenWhenHybridFilterFlagIsSet() {
        QueryBuilder originalQuery = QueryBuilders.matchAllQuery();
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(originalQuery);

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, true);

        assertThat(searchSource.query(), sameInstance(dlsQuery));
        assertThat(dlsQuery.must(), contains(sameInstance(originalQuery)));
    }

    @Test
    public void usesDlsQueryWhenSearchHasNoQuery() {
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource();

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, false);

        assertThat(searchSource.query(), sameInstance(dlsQuery));
        assertThat(dlsQuery.must(), empty());
        assertThat(dlsQuery.should(), hasSize(1));
    }

    @Test
    public void createsSearchSourceAndAppliesDlsWhenSearchHasNoSource() {
        SearchRequest searchRequest = new SearchRequest();
        BoolQueryBuilder dlsQuery = createDlsQuery();

        SearchSourceBuilder searchSource = DlsFilterLevelActionHandler.getOrCreateSearchSource(searchRequest);
        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, false);

        assertThat(searchRequest.source(), sameInstance(searchSource));
        assertThat(searchSource.query(), sameInstance(dlsQuery));
        assertThat(dlsQuery.must(), empty());
        assertThat(dlsQuery.should(), hasSize(1));
    }

    @Test
    public void preservesExistingSearchSource() {
        SearchSourceBuilder existingSearchSource = SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery());
        SearchRequest searchRequest = new SearchRequest().source(existingSearchSource);

        SearchSourceBuilder searchSource = DlsFilterLevelActionHandler.getOrCreateSearchSource(searchRequest);

        assertThat(searchSource, sameInstance(existingSearchSource));
        assertThat(searchRequest.source(), sameInstance(existingSearchSource));
    }

    @Test
    public void filterLevelDlsMarkerPreventsReentry() {
        assertDlsMarkerPreventsReentry(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE);
    }

    @Test
    public void hybridQueryDlsMarkerPreventsReentry() {
        assertDlsMarkerPreventsReentry(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED);
    }

    @Test
    public void scopesFilterLevelCompletionStateToChildRequest() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        SearchRequest searchRequest = new SearchRequest("index");
        ResolvedIndices resolved = ResolvedIndices.of("index");
        @SuppressWarnings("unchecked")
        IndexToRuleMap<DlsRestriction> restrictions = mock(IndexToRuleMap.class);
        ClusterService clusterService = mock(ClusterService.class);

        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(searchRequest);
        when(context.getResolvedIndices()).thenReturn(resolved);
        when(clusterService.state()).thenReturn(mock(ClusterState.class));
        when(restrictions.getIndexMap()).thenAnswer(invocation -> {
            // The marker belongs to the search that is sent after the filter is built and its lookups are resolved
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
            return ImmutableMap.of();
        });

        boolean result = DlsFilterLevelActionHandler.handle(
            context,
            restrictions,
            mock(ActionListener.class),
            mock(Client.class),
            clusterService,
            null,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(true));
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
    }

    @Test
    public void dispatchesHybridSearchWithHybridCompletionState() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        QueryBuilder filteredHybridQuery = mock(QueryBuilder.class);
        QueryBuilder originalSubquery = QueryBuilders.matchAllQuery();
        QueryBuilder[] filteredSubqueries = new QueryBuilder[1];
        SearchRequest searchRequest = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(hybridQuery));
        DocumentPrivileges.RenderedDlsQuery renderedDlsQuery = mock(DocumentPrivileges.RenderedDlsQuery.class);
        DlsRestriction dlsRestriction = new DlsRestriction(List.of(renderedDlsQuery));
        IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(ImmutableMap.of("index", dlsRestriction));
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        ClusterService clusterService = mock(ClusterService.class);
        Client nodeClient = mock(Client.class);
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        stubHybridQuery(hybridQuery, originalSubquery);
        stubHybridQuery(filteredHybridQuery, filteredSubqueries);
        when(hybridQuery.filter(any(QueryBuilder.class))).thenAnswer(invocation -> {
            filteredSubqueries[0] = originalSubquery.filter(invocation.getArgument(0));
            return filteredHybridQuery;
        });
        when(renderedDlsQuery.getQueryBuilder()).thenReturn(QueryBuilders.termQuery("tenant", "allowed"));
        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(searchRequest);
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
        when(clusterService.state()).thenReturn(mock(ClusterState.class));
        doAnswer(invocation -> {
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED), is("true"));
            return null;
        }).when(nodeClient).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());

        org.apache.logging.log4j.core.Logger logger = (org.apache.logging.log4j.core.Logger) LogManager.getLogger(
            DlsFilterLevelActionHandler.class
        );
        Level previousLevel = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        try {
            boolean result = DlsFilterLevelActionHandler.handle(
                context,
                restrictions,
                listener,
                nodeClient,
                clusterService,
                null,
                threadContext,
                DlsFilterLevelActionHandler.QueryHandling.HYBRID_WITH_READER_DLS
            );

            assertThat(result, is(false));
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED), is((String) null));
            assertThat(searchRequest.source().query(), sameInstance(filteredHybridQuery));
            verify(nodeClient).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
        } finally {
            logger.setLevel(previousLevel);
        }
    }

    @Test
    public void reportsHybridFilterFailureFromHandler() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        SearchRequest searchRequest = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(hybridQuery));
        DocumentPrivileges.RenderedDlsQuery renderedDlsQuery = mock(DocumentPrivileges.RenderedDlsQuery.class);
        DlsRestriction dlsRestriction = new DlsRestriction(List.of(renderedDlsQuery));
        IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(ImmutableMap.of("index", dlsRestriction));
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        ClusterService clusterService = mock(ClusterService.class);
        Client nodeClient = mock(Client.class);
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        stubHybridQuery(hybridQuery, QueryBuilders.matchAllQuery());
        when(hybridQuery.filter(any(QueryBuilder.class))).thenReturn(null);
        when(renderedDlsQuery.getQueryBuilder()).thenReturn(QueryBuilders.termQuery("tenant", "allowed"));
        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(searchRequest);
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
        when(clusterService.state()).thenReturn(mock(ClusterState.class));

        boolean result = DlsFilterLevelActionHandler.handle(
            context,
            restrictions,
            listener,
            nodeClient,
            clusterService,
            null,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.HYBRID_WITH_READER_DLS
        );

        assertThat(result, is(false));
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED), is((String) null));
        verify(listener).onFailure(
            org.mockito.ArgumentMatchers.argThat(
                exception -> exception instanceof OpenSearchSecurityException
                    && exception.getMessage().equals("Hybrid query returned no query after applying the DLS filter")
            )
        );
        verify(nodeClient, never()).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
    }

    @Test
    public void unmarkedClusterActionUsesNormalDispatchChecks() {
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("cluster:test");
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);

        boolean result = DlsFilterLevelActionHandler.handle(
            context,
            null,
            null,
            null,
            null,
            null,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(true));
    }

    @Test
    public void wrapsHybridQueryWhenHybridInjectionIsNotSelected() {
        QueryBuilder hybridQuery = mock(QueryBuilder.class);
        BoolQueryBuilder dlsQuery = createDlsQuery();
        SearchSourceBuilder searchSource = SearchSourceBuilder.searchSource().query(hybridQuery);

        when(hybridQuery.getName()).thenReturn("hybrid");

        DlsFilterLevelActionHandler.applyFilterLevelDls(searchSource, dlsQuery, false);

        assertThat(searchSource.query(), sameInstance(dlsQuery));
        assertThat(dlsQuery.must(), contains(sameInstance(hybridQuery)));
        verify(hybridQuery, never()).filter(dlsQuery);
    }

    @Test
    public void scopesHybridTermLookupStateAcrossAsyncCallbacks() {
        for (boolean queryLookup : List.of(false, true)) {
            for (boolean fail : List.of(false, true)) {
                assertHybridTermLookupDispatch(queryLookup, fail, false);
            }
        }
    }

    @Test
    public void rejectsSuggestionsForHybridFilterLevelDlsBeforeDispatch() {
        assertHybridTermLookupDispatch(false, false, true);
    }

    @Test
    public void filterLevelDispatchHandlesGetMultiGetAndCrossClusterShards() {
        for (ActionRequest request : List.of(
            new GetRequest("index", "id"),
            new MultiGetRequest().add("index", "id"),
            new ClusterSearchShardsRequest("index")
        )) {
            ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
            threadContext.putHeader("caller", "original");
            PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
            when(context.getAction()).thenReturn("indices:data/read/test");
            when(context.getRequest()).thenReturn(request);
            when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
            DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
            when(rule.getQueryBuilder()).thenReturn(QueryBuilders.termQuery("tenant", "allowed"));
            IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(ImmutableMap.of("index", new DlsRestriction(List.of(rule))));
            ClusterService clusterService = mock(ClusterService.class);
            when(clusterService.state()).thenReturn(mock(ClusterState.class));
            Client client = mock(Client.class);
            AtomicReference<Exception> failure = new AtomicReference<>();
            ActionListener<Object> listener = ActionListener.wrap(
                response -> { throw new AssertionError("unexpected response"); },
                error -> {
                    assertThat(threadContext.getHeader("caller"), is("original"));
                    assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
                    failure.set(error);
                }
            );
            RuntimeException searchFailure = new RuntimeException("search failed");
            doAnswer(invocation -> {
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is("true"));
                invocation.<ActionListener<SearchResponse>>getArgument(1).onFailure(searchFailure);
                return null;
            }).when(client).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());

            assertThat(
                DlsFilterLevelActionHandler.handle(
                    context,
                    restrictions,
                    listener,
                    client,
                    clusterService,
                    null,
                    threadContext,
                    DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
                ),
                is(false)
            );
            if (request instanceof ClusterSearchShardsRequest) {
                assertThat(
                    failure.get().getMessage(),
                    is("Filter-level DLS via cross cluster search is not available for scrolling and minimize_roundtrips=true")
                );
                verify(client, never()).search(
                    any(SearchRequest.class),
                    org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any()
                );
            } else {
                assertThat(failure.get(), sameInstance(searchFailure));
            }
            assertThat(threadContext.getHeader("caller"), is("original"));
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
        }
    }

    @Test
    public void sourceLessSearchInHybridFilterLevelModeReceivesDlsQuery() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        SearchRequest request = new SearchRequest().indices("index");
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(request);
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
        DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
        QueryBuilder dls = QueryBuilders.termQuery("tenant", "allowed");
        when(rule.getQueryBuilder()).thenReturn(dls);
        IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(ImmutableMap.of("index", new DlsRestriction(List.of(rule))));
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenReturn(mock(ClusterState.class));
        Client client = mock(Client.class);
        assertThat(
            DlsFilterLevelActionHandler.handle(
                context,
                restrictions,
                mock(ActionListener.class),
                client,
                clusterService,
                null,
                threadContext,
                DlsFilterLevelActionHandler.QueryHandling.HYBRID_FILTER_LEVEL
            ),
            is(false)
        );
        assertThat(((BoolQueryBuilder) request.source().query()).should(), contains(sameInstance(dls)));
        verify(client).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
    }

    private static void assertHybridTermLookupDispatch(boolean queryLookup, boolean fail, boolean suggest) {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            threadContext.putHeader("caller", "original");
            QueryBuilder hybrid = mock(QueryBuilder.class);
            QueryBuilder[] branches = { QueryBuilders.matchAllQuery(), QueryBuilders.termQuery("tag", "search") };
            stubHybridQuery(hybrid, branches);
            when(hybrid.filter(any(QueryBuilder.class))).thenAnswer(invocation -> {
                for (int i = 0; i < branches.length; i++) {
                    branches[i] = branches[i].filter(invocation.getArgument(0));
                }
                return hybrid;
            });
            SearchRequest request = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(hybrid));
            if (suggest) {
                request.source().suggest(new SuggestBuilder().addSuggestion("suggest", new TermSuggestionBuilder("tag").text("search")));
            }
            TermsLookup lookup = queryLookup
                ? new TermsLookup("lookup", null, "tenants", QueryBuilders.termQuery("user", "alice"))
                : new TermsLookup("lookup", "alice", "tenants");
            DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
            when(rule.getQueryBuilder()).thenReturn(QueryBuilders.termsLookupQuery("tenant", lookup));
            IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(ImmutableMap.of("index", new DlsRestriction(List.of(rule))));
            PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
            when(context.getAction()).thenReturn("indices:data/read/search");
            when(context.getRequest()).thenReturn(request);
            when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
            ClusterService clusterService = mock(ClusterService.class);
            when(clusterService.state()).thenReturn(mock(ClusterState.class));
            Client client = mock(Client.class);
            IndicesService indicesService = mock(IndicesService.class);
            DlsLookupTestSupport.stubRewriteContext(indicesService, client);
            DlsLookupTestSupport.stubLookupResponses(client, threadContext, queryLookup);
            AtomicReference<QueryBuilder> dlsFilter = new AtomicReference<>();
            when(hybrid.filter(any(QueryBuilder.class))).thenAnswer(invocation -> {
                dlsFilter.set(invocation.getArgument(0));
                for (int i = 0; i < branches.length; i++) {
                    branches[i] = branches[i].filter(invocation.getArgument(0));
                }
                return hybrid;
            });
            AtomicReference<ActionListener<SearchResponse>> callback = new AtomicReference<>();
            AtomicReference<Supplier<ThreadContext.StoredContext>> childContext = new AtomicReference<>();
            doAnswer(invocation -> {
                assertThat(request.source().query(), sameInstance(hybrid));
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is("true"));
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED), is((String) null));
                // The lookups of the DLS rule are resolved, and the document allow list is not applied to the search
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER), is((String) null));
                assertThat(
                    QueryBuilderTraverser.findAll(
                        dlsFilter.get(),
                        q -> q instanceof TermsQueryBuilder terms && terms.termsLookup() != null
                    ),
                    is(java.util.Set.of())
                );
                callback.set(invocation.getArgument(1));
                childContext.set(threadContext.newRestorableContext(false));
                return null;
            }).when(client).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
            AtomicInteger completed = new AtomicInteger();
            RuntimeException failure = new RuntimeException("search failed");
            Runnable assertCallerContext = () -> {
                assertThat(threadContext.getHeader("caller"), is("original"));
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED), is((String) null));
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER), is((String) null));
                completed.incrementAndGet();
            };
            ActionListener<SearchResponse> listener = ActionListener.wrap(response -> {
                assertThat(fail || suggest, is(false));
                assertCallerContext.run();
            }, error -> {
                if (suggest) {
                    assertThat(
                        error.getMessage(),
                        is("Suggestions are not supported when document-level security is applied at filter level")
                    );
                } else {
                    assertThat(fail, is(true));
                    assertThat(error, sameInstance(failure));
                }
                assertCallerContext.run();
            });
            boolean result = DlsFilterLevelActionHandler.handle(
                context,
                restrictions,
                listener,
                client,
                clusterService,
                indicesService,
                threadContext,
                DlsFilterLevelActionHandler.QueryHandling.HYBRID_FILTER_LEVEL
            );
            assertThat(result, is(false));
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER), is((String) null));
            if (suggest) {
                verify(client, never()).search(
                    any(SearchRequest.class),
                    org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any()
                );
                verify(hybrid, never()).filter(any(QueryBuilder.class));
            } else {
                assertThat(completed.get(), is(0));
                try (ThreadContext.StoredContext worker = threadContext.stashContext()) {
                    threadContext.putHeader("worker", "unrelated");
                    try (ThreadContext.StoredContext child = childContext.get().get()) {
                        if (fail) {
                            callback.get().onFailure(failure);
                        } else {
                            callback.get().onResponse(mock(SearchResponse.class));
                        }
                        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is("true"));
                    }
                    assertThat(threadContext.getHeader("worker"), is("unrelated"));
                    assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER), is((String) null));
                }
            }
            assertThat(completed.get(), is(1));
            assertThat(threadContext.getHeader("caller"), is("original"));
        }
    }

    private static BoolQueryBuilder createDlsQuery() {
        return QueryBuilders.boolQuery().minimumShouldMatch(1).should(QueryBuilders.termQuery("tenant", "allowed"));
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

    private static void stubDirectSubquery(QueryBuilder subquery) {
        doAnswer(invocation -> {
            invocation.<QueryBuilderVisitor>getArgument(0).accept(subquery);
            return null;
        }).when(subquery).visit(any(QueryBuilderVisitor.class));
    }

    private static void stubFilterAwareQuery(QueryBuilder query, String name, Supplier<QueryBuilder> filterSupplier) {
        doAnswer(invocation -> {
            QueryBuilderVisitor visitor = invocation.getArgument(0);
            visitor.accept(query);
            QueryBuilder filter = filterSupplier.get();
            if (filter != null) {
                filter.visit(visitor.getChildVisitor(BooleanClause.Occur.FILTER));
            }
            return null;
        }).when(query).visit(any(QueryBuilderVisitor.class));
        when(query.getName()).thenReturn(name);
    }

    private static void stubKnnQuery(QueryBuilder query, QueryBuilder filter) {
        stubFilterAwareQuery(query, "knn", () -> filter);
        when(query.boost()).thenReturn(1.0f);
    }

    private static void assertDlsMarkerPreventsReentry(String header) {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putHeader(header, "true");
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(new SearchRequest("index"));

        boolean result = DlsFilterLevelActionHandler.handle(
            context,
            null,
            null,
            null,
            null,
            null,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(true));
    }

    private static IndexToRuleMap<DlsRestriction> restrictionsWithLookup() {
        DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
        when(rule.getQueryBuilder()).thenReturn(QueryBuilders.termsLookupQuery("tenant", new TermsLookup("lookup", "alice", "tenants")));
        return new IndexToRuleMap<>(ImmutableMap.of("index", new DlsRestriction(List.of(rule))));
    }

    private static PrivilegesEvaluationContext searchContext(SearchRequest request) {
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/search");
        when(context.getRequest()).thenReturn(request);
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
        return context;
    }

    @Test
    public void doesNotSendSearchWhenLookupOfDlsRuleFails() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            threadContext.putHeader("caller", "original");
            SearchRequest request = new SearchRequest("index").source(
                SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery())
            );
            ClusterService clusterService = mock(ClusterService.class);
            when(clusterService.state()).thenReturn(mock(ClusterState.class));
            Client client = mock(Client.class);
            IndicesService indicesService = mock(IndicesService.class);
            RuntimeException failure = new RuntimeException("lookup failed");
            DlsLookupTestSupport.stubRewriteContext(indicesService, client);
            DlsLookupTestSupport.stubLookupResponses(client, threadContext, false, failure);
            AtomicReference<Exception> received = new AtomicReference<>();
            ActionListener<Object> listener = ActionListener.wrap(
                response -> { throw new AssertionError("unexpected response"); },
                error -> {
                    assertThat(threadContext.getHeader("caller"), is("original"));
                    assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER), is((String) null));
                    received.set(error);
                }
            );

            boolean result = DlsFilterLevelActionHandler.handle(
                searchContext(request),
                restrictionsWithLookup(),
                listener,
                client,
                clusterService,
                indicesService,
                threadContext,
                DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
            );

            assertThat(result, is(false));
            assertThat(received.get(), instanceOf(OpenSearchSecurityException.class));
            assertThat(received.get().getMessage(), is("Unable to handle filter level DLS"));
            assertThat(received.get().getCause(), sameInstance(failure));
            verify(client, never()).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
        }
    }

    @Test
    public void sendsSearchWithResolvedLookupAndWithoutGrant() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            SearchRequest request = new SearchRequest("index").source(
                SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery())
            );
            ClusterService clusterService = mock(ClusterService.class);
            when(clusterService.state()).thenReturn(mock(ClusterState.class));
            Client client = mock(Client.class);
            IndicesService indicesService = mock(IndicesService.class);
            DlsLookupTestSupport.stubRewriteContext(indicesService, client);
            DlsLookupTestSupport.stubLookupResponses(client, threadContext, false);
            AtomicReference<SearchRequest> sent = new AtomicReference<>();
            doAnswer(invocation -> {
                sent.set(invocation.getArgument(0));
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is("true"));
                assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER), is((String) null));
                assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(sent.get(), threadContext), is(true));
                return null;
            }).when(client).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());

            DlsFilterLevelActionHandler.handle(
                searchContext(request),
                restrictionsWithLookup(),
                mock(ActionListener.class),
                client,
                clusterService,
                indicesService,
                threadContext,
                DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
            );

            assertThat(sent.get(), sameInstance(request));
            BoolQueryBuilder query = (BoolQueryBuilder) request.source().query();
            assertThat(query.must(), contains(QueryBuilders.matchAllQuery()));
            assertThat(
                QueryBuilderTraverser.findAll(query, q -> q instanceof TermsQueryBuilder terms && terms.termsLookup() != null),
                is(java.util.Set.of())
            );
            // The request is no longer marked once the handler is done
            assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(request, threadContext), is(false));
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
        }
    }

    @Test
    public void nestedSearchGetsDlsQueryOfItsIndices() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        QueryBuilder dls = QueryBuilders.termQuery("tenant", "allowed");
        DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
        when(rule.getQueryBuilder()).thenReturn(dls);
        IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(ImmutableMap.of("index", new DlsRestriction(List.of(rule))));
        SearchRequest request = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery()));
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenReturn(mock(ClusterState.class));
        ActionListener<?> listener = mock(ActionListener.class);

        boolean result = DlsFilterLevelActionHandler.handleNestedSearch(
            searchContext(request),
            restrictions,
            listener,
            clusterService,
            threadContext
        );

        assertThat(result, is(true));
        BoolQueryBuilder query = (BoolQueryBuilder) request.source().query();
        assertThat(query.should(), contains(sameInstance(dls)));
        assertThat(query.must(), contains(QueryBuilders.matchAllQuery()));
        assertThat(request.requestCache(), is(false));
        verify(listener, never()).onFailure(any());
    }

    @Test
    public void nestedSearchOnIndexWithLookupInDlsIsRejected() {
        SearchRequest request = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery()));
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenReturn(mock(ClusterState.class));
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        boolean result = DlsFilterLevelActionHandler.handleNestedSearch(
            searchContext(request),
            restrictionsWithLookup(),
            listener,
            clusterService,
            new ThreadContext(Settings.EMPTY)
        );

        assertThat(result, is(false));
        verify(listener).onFailure(any(OpenSearchSecurityException.class));
        assertThat(request.source().query(), sameInstance(request.source().query()));
        assertThat(request.source().query(), is((QueryBuilder) QueryBuilders.matchAllQuery()));
    }

    @Test
    public void convertsGetIssuedWhileAnotherSearchIsProcessed() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");
        SearchRequest outerSearch = new SearchRequest("outer");
        DlsFilterLevelActionHandler.rememberFilterLevelDlsRequest(threadContext, outerSearch);

        DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
        when(rule.getQueryBuilder()).thenReturn(QueryBuilders.termQuery("tenant", "allowed"));
        IndexToRuleMap<DlsRestriction> restrictions = new IndexToRuleMap<>(ImmutableMap.of("index", new DlsRestriction(List.of(rule))));
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/get");
        when(context.getRequest()).thenReturn(new GetRequest("index", "1"));
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenReturn(mock(ClusterState.class));
        Client client = mock(Client.class);
        AtomicReference<SearchRequest> sent = new AtomicReference<>();
        doAnswer(invocation -> {
            sent.set(invocation.getArgument(0));
            // The marker header is present once, and the converted search is known as a search with a filter-level DLS query
            assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is("true"));
            assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(sent.get(), threadContext), is(true));
            return null;
        }).when(client).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());

        boolean result = DlsFilterLevelActionHandler.handle(
            context,
            restrictions,
            mock(ActionListener.class),
            client,
            clusterService,
            null,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(false));
        assertThat(sent.get() != null, is(true));
        assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(outerSearch, threadContext), is(true));
    }

    private static IndexToRuleMap<DlsRestriction> restrictionsWithoutLookup() {
        DocumentPrivileges.RenderedDlsQuery rule = mock(DocumentPrivileges.RenderedDlsQuery.class);
        when(rule.getQueryBuilder()).thenReturn(QueryBuilders.termQuery("tenant", "allowed"));
        return new IndexToRuleMap<>(ImmutableMap.of("index", new DlsRestriction(List.of(rule))));
    }

    @SuppressWarnings("unchecked")
    private static IndexToRuleMap<DlsRestriction> failingRestrictions() {
        IndexToRuleMap<DlsRestriction> restrictions = mock(IndexToRuleMap.class);
        when(restrictions.getIndexMap()).thenThrow(new IllegalStateException("cannot build"));
        return restrictions;
    }

    private static ClusterService clusterServiceWithState() {
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state()).thenReturn(mock(ClusterState.class));
        return clusterService;
    }

    @Test
    public void rememberedSearchRequestsAreComparedByIdentity() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        SearchRequest remembered = new SearchRequest("index");
        SearchRequest equalRequest = new SearchRequest("index");

        assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(remembered, threadContext), is(false));
        assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(null, threadContext), is(false));

        DlsFilterLevelActionHandler.rememberFilterLevelDlsRequest(threadContext, remembered);

        assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(remembered, threadContext), is(true));
        assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(equalRequest, threadContext), is(false));
        assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(null, threadContext), is(false));
    }

    @Test
    public void nestedSearchRejectsOtherRequestTypes() {
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/get");
        when(context.getRequest()).thenReturn(new GetRequest("index", "1"));
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        boolean result = DlsFilterLevelActionHandler.handleNestedSearch(
            context,
            restrictionsWithoutLookup(),
            listener,
            clusterServiceWithState(),
            new ThreadContext(Settings.EMPTY)
        );

        assertThat(result, is(false));
        verify(listener).onFailure(any(OpenSearchSecurityException.class));
    }

    @Test
    public void nestedSearchFailsWhenFilterCannotBeBuilt() {
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        boolean result = DlsFilterLevelActionHandler.handleNestedSearch(
            searchContext(new SearchRequest("index")),
            failingRestrictions(),
            listener,
            clusterServiceWithState(),
            new ThreadContext(Settings.EMPTY)
        );

        assertThat(result, is(false));
        verify(listener).onFailure(any(OpenSearchSecurityException.class));
    }

    @Test
    public void nestedSearchWithoutRulesForItsIndicesIsNotChanged() {
        SearchRequest request = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery()));
        QueryBuilder query = request.source().query();
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);

        boolean result = DlsFilterLevelActionHandler.handleNestedSearch(
            searchContext(request),
            new IndexToRuleMap<>(ImmutableMap.of()),
            listener,
            clusterServiceWithState(),
            new ThreadContext(Settings.EMPTY)
        );

        assertThat(result, is(true));
        assertThat(request.source().query(), sameInstance(query));
        verify(listener, never()).onFailure(any());
    }

    @Test
    public void failsWhenFilterCannotBeBuilt() {
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);
        Client client = mock(Client.class);

        boolean result = DlsFilterLevelActionHandler.handle(
            searchContext(new SearchRequest("index")),
            failingRestrictions(),
            listener,
            client,
            clusterServiceWithState(),
            null,
            new ThreadContext(Settings.EMPTY),
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(false));
        verify(listener).onFailure(any(OpenSearchSecurityException.class));
        verify(client, never()).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
    }

    @Test
    public void rejectsUnsupportedRequestType() {
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/tv");
        when(context.getRequest()).thenReturn(new TermVectorsRequest("index", "1"));
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);
        Client client = mock(Client.class);

        boolean result = DlsFilterLevelActionHandler.handle(
            context,
            restrictionsWithoutLookup(),
            listener,
            client,
            clusterServiceWithState(),
            null,
            new ThreadContext(Settings.EMPTY),
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(false));
        verify(listener).onFailure(any(OpenSearchSecurityException.class));
        verify(client, never()).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
    }

    @Test
    public void failsWhenLookupsCannotBeResolved() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        IndicesService indicesService = mock(IndicesService.class);
        when(indicesService.getRewriteContext(any())).thenThrow(new IllegalStateException("no rewrite context"));
        @SuppressWarnings("unchecked")
        ActionListener<Object> listener = mock(ActionListener.class);
        Client client = mock(Client.class);

        boolean result = DlsFilterLevelActionHandler.handle(
            searchContext(new SearchRequest("index")),
            restrictionsWithLookup(),
            listener,
            client,
            clusterServiceWithState(),
            indicesService,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(false));
        verify(listener).onFailure(any(OpenSearchSecurityException.class));
        verify(client, never()).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER), is((String) null));
    }

    @Test
    public void convertsMultiGetIssuedWhileAnotherSearchIsProcessed() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");
        DlsFilterLevelActionHandler.rememberFilterLevelDlsRequest(threadContext, new SearchRequest("outer"));
        PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
        when(context.getAction()).thenReturn("indices:data/read/mget");
        when(context.getRequest()).thenReturn(new MultiGetRequest().add("index", "1"));
        when(context.getResolvedIndices()).thenReturn(ResolvedIndices.of("index"));
        Client client = mock(Client.class);
        AtomicReference<SearchRequest> sent = new AtomicReference<>();
        doAnswer(invocation -> {
            sent.set(invocation.getArgument(0));
            assertThat(DlsFilterLevelActionHandler.isFilterLevelDlsRequest(sent.get(), threadContext), is(true));
            return null;
        }).when(client).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());

        boolean result = DlsFilterLevelActionHandler.handle(
            context,
            restrictionsWithoutLookup(),
            mock(ActionListener.class),
            client,
            clusterServiceWithState(),
            null,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(result, is(false));
        assertThat(sent.get() != null, is(true));
    }

    @Test
    public void lookupRequestsAreChildrenOfTheSearchTask() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        SearchRequest request = new SearchRequest("index").source(SearchSourceBuilder.searchSource().query(QueryBuilders.matchAllQuery()));
        PrivilegesEvaluationContext context = searchContext(request);
        Task task = mock(Task.class);
        when(task.getId()).thenReturn(7L);
        when(context.getTask()).thenReturn(task);
        DiscoveryNode localNode = mock(DiscoveryNode.class);
        when(localNode.getId()).thenReturn("node-1");
        ClusterService clusterService = clusterServiceWithState();
        when(clusterService.localNode()).thenReturn(localNode);
        Client client = mock(Client.class);
        IndicesService indicesService = mock(IndicesService.class);
        DlsLookupTestSupport.stubRewriteContext(indicesService, client);
        GetResponse lookup = mock(GetResponse.class);
        when(lookup.getSourceAsMap()).thenReturn(java.util.Map.of("tenants", List.of("allowed")));
        AtomicReference<GetRequest> lookupRequest = new AtomicReference<>();
        doAnswer(call -> {
            lookupRequest.set(call.getArgument(1));
            call.<ActionListener<GetResponse>>getArgument(2).onResponse(lookup);
            return null;
        }).when(client).execute(eq(GetAction.INSTANCE), any(GetRequest.class), any());

        DlsFilterLevelActionHandler.handle(
            context,
            restrictionsWithLookup(),
            mock(ActionListener.class),
            client,
            clusterService,
            indicesService,
            threadContext,
            DlsFilterLevelActionHandler.QueryHandling.FILTER_LEVEL
        );

        assertThat(lookupRequest.get().getParentTask(), is(new TaskId("node-1", 7L)));
        verify(client).search(any(SearchRequest.class), org.mockito.ArgumentMatchers.<ActionListener<SearchResponse>>any());
    }
}
