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

import org.apache.lucene.search.TotalHits;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.admin.indices.settings.get.GetSettingsAction;
import org.opensearch.action.admin.indices.settings.get.GetSettingsRequest;
import org.opensearch.action.admin.indices.settings.get.GetSettingsResponse;
import org.opensearch.action.get.GetAction;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.query.BaseQueryRewriteContext;
import org.opensearch.indices.IndicesService;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Stubs the requests of terms lookups of DLS rules, which are resolved before a request with filter-level DLS is sent.
 */
final class DlsLookupTestSupport {

    private DlsLookupTestSupport() {}

    /**
     * Makes the given IndicesService return a rewrite context which sends its requests to the given client.
     */
    static void stubRewriteContext(IndicesService indicesService, Client client) {
        when(client.settings()).thenReturn(Settings.EMPTY);
        when(indicesService.getRewriteContext(any())).thenReturn(
            new BaseQueryRewriteContext(NamedXContentRegistry.EMPTY, new NamedWriteableRegistry(List.of()), client, () -> 0L)
        );
    }

    /**
     * Answers the lookup requests of a terms lookup with the value {@code allowed}. Each request must be covered by the
     * document allow list that is applied to it, and must not carry the marker of the request it belongs to.
     */
    static void stubLookupResponses(Client client, ThreadContext threadContext, boolean queryLookup) {
        stubLookupResponses(client, threadContext, queryLookup, null);
    }

    /**
     * Same as {@link #stubLookupResponses(Client, ThreadContext, boolean)}; if a failure is given, the lookup request fails
     * with it.
     */
    static void stubLookupResponses(Client client, ThreadContext threadContext, boolean queryLookup, RuntimeException failure) {
        if (queryLookup) {
            GetSettingsResponse settings = mock(GetSettingsResponse.class);
            when(settings.getIndexToSettings()).thenReturn(Map.of("lookup", Settings.EMPTY));
            SearchHit hit = new SearchHit(0).sourceRef(new BytesArray("{\"tenants\":[\"allowed\"]}"));
            SearchHits hits = new SearchHits(new SearchHit[] { hit }, new TotalHits(1, TotalHits.Relation.EQUAL_TO), 1);
            SearchResponse lookup = mock(SearchResponse.class);
            when(lookup.getHits()).thenReturn(hits);
            doAnswer(call -> {
                assertLookupContext(threadContext, call.getArgument(1));
                ActionListener<GetSettingsResponse> listener = call.getArgument(2);
                if (failure != null) {
                    listener.onFailure(failure);
                } else {
                    listener.onResponse(settings);
                }
                return null;
            }).when(client).execute(eq(GetSettingsAction.INSTANCE), any(GetSettingsRequest.class), any());
            doAnswer(call -> {
                assertLookupContext(threadContext, call.getArgument(1));
                call.<ActionListener<SearchResponse>>getArgument(2).onResponse(lookup);
                return null;
            }).when(client).execute(eq(SearchAction.INSTANCE), any(SearchRequest.class), any());
        } else {
            GetResponse lookup = mock(GetResponse.class);
            when(lookup.getSourceAsMap()).thenReturn(Map.of("tenants", List.of("allowed")));
            doAnswer(call -> {
                assertLookupContext(threadContext, call.getArgument(1));
                ActionListener<GetResponse> listener = call.getArgument(2);
                if (failure != null) {
                    listener.onFailure(failure);
                } else {
                    listener.onResponse(lookup);
                }
                return null;
            }).when(client).execute(eq(GetAction.INSTANCE), any(GetRequest.class), any());
        }
    }

    private static void assertLookupContext(ThreadContext threadContext, Object lookupRequest) {
        // The marker belongs to the search that is sent after the lookups; the lookups are sent without it
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED), is((String) null));
        assertThat(
            "lookup request is covered by the document allow list: " + lookupRequest,
            DocumentAllowList.get(threadContext).isAllowed((ActionRequest) lookupRequest),
            is(true)
        );
    }
}
