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
package org.opensearch.security.privileges.dlsfls;

import java.util.List;

import org.junit.Test;

import org.opensearch.index.query.MatchAllQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.instanceOf;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

/**
 * Unit tests on the DlsRestriction class.
 */
public class DlsRestrictionTest {

    @Test
    public void query_unrestricted() {
        assertThat(DlsRestriction.NONE.query(), instanceOf(MatchAllQueryBuilder.class));
        assertThat(new DlsRestriction(List.of()).query(), instanceOf(MatchAllQueryBuilder.class));
    }

    @Test
    public void query_single() {
        QueryBuilder query = QueryBuilders.termQuery("tenant", "blue");

        assertEquals(query, new DlsRestriction(List.of(rendered(query))).query());
    }

    @Test
    public void equals_sameQueries() {
        DlsRestriction restriction = restriction(QueryBuilders.termQuery("tenant", "blue"), QueryBuilders.termQuery("tenant", "green"));
        // Rendered from a different source, which does not matter.
        DlsRestriction other = new DlsRestriction(
            List.of(
                new DocumentPrivileges.RenderedDlsQuery(QueryBuilders.termQuery("tenant", "blue"), "{\"term\":{\"tenant\":\"blue\"}}"),
                new DocumentPrivileges.RenderedDlsQuery(QueryBuilders.termQuery("tenant", "green"), "{\"term\":{\"tenant\":\"green\"}}")
            )
        );

        assertEquals(restriction, other);
        assertEquals(restriction.hashCode(), other.hashCode());
        assertEquals(DlsRestriction.NONE, new DlsRestriction(List.of()));
        assertEquals(DlsRestriction.NONE.hashCode(), new DlsRestriction(List.of()).hashCode());
    }

    @Test
    public void equals_differentQueries() {
        DlsRestriction restriction = restriction(QueryBuilders.termQuery("tenant", "blue"), QueryBuilders.termQuery("tenant", "green"));

        assertNotEquals(restriction, restriction(QueryBuilders.termQuery("tenant", "blue"), QueryBuilders.termQuery("tenant", "red")));
        assertNotEquals(restriction, restriction(QueryBuilders.termQuery("tenant", "blue")));
        assertNotEquals(restriction, restriction(QueryBuilders.termQuery("tenant", "green"), QueryBuilders.termQuery("tenant", "blue")));
        assertNotEquals(restriction, DlsRestriction.NONE);
        assertNotEquals(restriction, DlsRestriction.FULL);
        assertNotEquals(restriction, "DLS");
    }

    private static DlsRestriction restriction(QueryBuilder... queries) {
        return new DlsRestriction(List.of(queries).stream().map(DlsRestrictionTest::rendered).toList());
    }

    private static DocumentPrivileges.RenderedDlsQuery rendered(QueryBuilder query) {
        return new DocumentPrivileges.RenderedDlsQuery(query, query.toString());
    }
}
