/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.search.internal;

import java.util.List;

import org.apache.lucene.search.Query;

import org.mockito.ArgumentCaptor;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/** Mock searchers that record the visible subset a search declares, which only this package can observe. */
public final class VisibleSubsetDeclarations {

    private VisibleSubsetDeclarations() {}

    /** A searcher that accepts a declaration. */
    public static ContextIndexSearcher accepting() {
        return mock(ContextIndexSearcher.class);
    }

    /** A searcher that already holds a different declaration, as one through a {@code filtered_stats} alias does. */
    public static ContextIndexSearcher holdingAnotherDeclaration() {
        ContextIndexSearcher searcher = mock(ContextIndexSearcher.class);
        doThrow(new IllegalStateException("Declare one mandatory filter before reading statistics")).when(searcher)
            .visibleSubsetFilter(any());
        return searcher;
    }

    /** The filters declared on a mock searcher. */
    public static List<Query> declared(ContextIndexSearcher searcher) {
        ArgumentCaptor<Query> filters = ArgumentCaptor.forClass(Query.class);
        verify(searcher, atLeast(0)).visibleSubsetFilter(filters.capture());
        return filters.getAllValues();
    }
}
