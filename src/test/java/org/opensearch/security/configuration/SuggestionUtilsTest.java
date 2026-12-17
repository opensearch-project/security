/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import org.junit.Test;

import org.opensearch.action.search.SearchRequest;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.suggest.SuggestBuilder;
import org.opensearch.search.suggest.SuggestBuilders;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

public class SuggestionUtilsTest {

    @Test
    public void requestWithoutSourceHasNoSuggestion() {
        final var request = new SearchRequest();

        assertThat(SuggestionUtils.containsSuggestion(request), is(false));
        assertThat(SuggestionUtils.containsVocabularySuggestion(request), is(false));
    }

    @Test
    public void requestWithEmptySuggestHasNoSuggestion() {
        final var request = searchWith(new SuggestBuilder());

        assertThat(SuggestionUtils.containsSuggestion(request), is(false));
        assertThat(SuggestionUtils.containsVocabularySuggestion(request), is(false));
    }

    @Test
    public void completionSuggestionIsNotAVocabularySuggestion() {
        final var request = searchWith(new SuggestBuilder().addSuggestion("names", SuggestBuilders.completionSuggestion("name")));

        assertThat(SuggestionUtils.containsSuggestion(request), is(true));
        assertThat(SuggestionUtils.containsVocabularySuggestion(request), is(false));
    }

    @Test
    public void termAndPhraseSuggestionsAreVocabularySuggestions() {
        final var term = searchWith(new SuggestBuilder().addSuggestion("spelling", SuggestBuilders.termSuggestion("title")));
        final var phrase = searchWith(new SuggestBuilder().addSuggestion("spelling", SuggestBuilders.phraseSuggestion("title")));

        assertThat(SuggestionUtils.containsSuggestion(term), is(true));
        assertThat(SuggestionUtils.containsVocabularySuggestion(term), is(true));
        assertThat(SuggestionUtils.containsSuggestion(phrase), is(true));
        assertThat(SuggestionUtils.containsVocabularySuggestion(phrase), is(true));
    }

    private static SearchRequest searchWith(final SuggestBuilder suggestBuilder) {
        return new SearchRequest().source(new SearchSourceBuilder().suggest(suggestBuilder));
    }
}
