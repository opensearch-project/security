/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import org.opensearch.action.search.SearchRequest;
import org.opensearch.search.suggest.phrase.PhraseSuggestionBuilder;
import org.opensearch.search.suggest.term.TermSuggestionBuilder;

/**
 * Helpers for checking which suggestions a search request contains.
 */
final class SuggestionUtils {

    private SuggestionUtils() {}

    /**
     * Returns true if the search contains at least one suggestion.
     */
    static boolean containsSuggestion(final SearchRequest searchRequest) {
        return searchRequest.source() != null
            && searchRequest.source().suggest() != null
            && searchRequest.source().suggest().getSuggestions().isEmpty() == false;
    }

    /**
     * Returns true if the search contains a term or phrase suggestion. These suggesters read candidates from the index's term
     * dictionary, which includes terms from documents and fields that DLS, FLS and field masking hide from the user.
     */
    static boolean containsVocabularySuggestion(final SearchRequest searchRequest) {
        return containsSuggestion(searchRequest)
            && searchRequest.source()
                .suggest()
                .getSuggestions()
                .values()
                .stream()
                .anyMatch(suggestion -> suggestion instanceof TermSuggestionBuilder || suggestion instanceof PhraseSuggestionBuilder);
    }
}
