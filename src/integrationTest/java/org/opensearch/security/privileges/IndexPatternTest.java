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
package org.opensearch.security.privileges;

import java.time.ZonedDateTime;
import java.time.temporal.ChronoField;

import org.junit.Test;

import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.security.util.MockPrivilegeEvaluationContextBuilder;

import static org.opensearch.security.util.MockIndexMetadataBuilder.indices;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class IndexPatternTest {
    final static int CURRENT_YEAR = ZonedDateTime.now().get(ChronoField.YEAR);
    final static int NEXT_YEAR = CURRENT_YEAR + 1;

    final static Metadata INDEX_METADATA = //
        indices("index_a11", "index_a12", "index_a21", "index_a22", "index_b1", "index_b2")//
            .alias("alias_a")
            .of("index_a11", "index_a12", "index_a21", "index_a22")//
            .alias("alias_b")
            .of("index_b1", "index_b2")//
            .dataStream("data_stream_a1")//
            .dataStream("data_stream_b1")//
            .index("index_year_" + CURRENT_YEAR)//
            .index("index_year_" + NEXT_YEAR)//
            .alias("alias_year_" + CURRENT_YEAR)
            .of("index_current_year")//
            .alias("alias_year_" + NEXT_YEAR)
            .of("index_next_year")//
            .build();
    final static ClusterState CLUSTER_STATE = ClusterState.builder(ClusterState.EMPTY_STATE).metadata(INDEX_METADATA).build();

    @Test
    public void constantIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("index_a11");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());
        assertFalse(indexPattern.isEmpty());
        assertTrue(indexPattern.dynamicOnly().isEmpty());
        assertEquals("index_a11", indexPattern.toString());

        assertTrue(indexPattern.matches("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("index_a12", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void constantAlias() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("alias_a");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());

        assertTrue(indexPattern.matches("alias_a", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("alias_a1", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void constantAlias_onIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("alias_a");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());

        assertTrue(indexPattern.matches("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("index_b1", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void matchesParentOfMemberButNotName_alias() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("alias_a");

        assertTrue(indexPattern.matchesParentOfMemberButNotName("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName("index_b1", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName("alias_a", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName("alias_b", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName("not_existing", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void matchesParentOfMemberButNotName_otherAliasOverSameIndex() throws Exception {
        Metadata metadata = indices("index_1", "index_2").alias("view").of("index_1").alias("other").of("index_1", "index_2").build();
        IndexPattern indexPattern = IndexPattern.from("view");

        assertTrue(indexPattern.matchesParentOfMemberButNotName("other", ctx(), metadata.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName("view", ctx(), metadata.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName("index_2", ctx(), metadata.getIndicesLookup()));
        assertFalse(IndexPattern.from("view", "index_1").matchesParentOfMemberButNotName("other", ctx(), metadata.getIndicesLookup()));
    }

    @Test
    public void matchesParentOfMemberButNotName_dataStream() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("data_stream_a1");

        assertTrue(indexPattern.matchesParentOfMemberButNotName(".ds-data_stream_a1-000001", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName(".ds-data_stream_b1-000001", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void matchesParentOfMemberButNotName_templatedAlias() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("alias_${attrs.a}");

        assertTrue(indexPattern.matchesParentOfMemberButNotName("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matchesParentOfMemberButNotName("index_b1", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void matchesParentOfMemberButNotName_patternAlsoMatchesIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("alias_a", "index_a11");

        assertFalse(indexPattern.matchesParentOfMemberButNotName("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertTrue(indexPattern.matchesParentOfMemberButNotName("index_a12", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void constantDataStream_onIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("data_stream_a1");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());

        assertTrue(indexPattern.matches(".ds-data_stream_a1-000001", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches(".ds-data_stream_a2-000001", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void patternIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("index_a1*");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());

        assertTrue(indexPattern.matches("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("index_a21", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void patternAlias() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("alias_a*");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());

        assertTrue(indexPattern.matches("alias_a", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("alias_b", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void patternAlias_onIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("alias_a*");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());

        assertTrue(indexPattern.matches("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("index_b1", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void patternDataStream_onIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("data_stream_a*");
        assertTrue(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());

        assertTrue(indexPattern.matches(".ds-data_stream_a1-000001", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches(".ds-data_stream_b1-000001", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    /**
     * Static invalid regular expressions are just ignored
     */
    @Test
    public void regex_invalid() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("/index_x\\/");
        assertFalse(indexPattern.hasStaticPattern());
        assertFalse(indexPattern.hasDynamicPattern());
        assertTrue(indexPattern.isEmpty());
    }

    @Test
    public void dateMathIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("<index_year_{now/y{yyyy}}>");
        assertFalse(indexPattern.hasStaticPattern());
        assertTrue(indexPattern.hasDynamicPattern());
        assertEquals("<index_year_{now/y{yyyy}}>", indexPattern.toString());

        assertTrue(indexPattern.matches("index_year_" + CURRENT_YEAR, ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("index_year_" + NEXT_YEAR, ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test
    public void dateMathAlias_onIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("<alias_year_{now/y{yyyy}}>");
        assertFalse(indexPattern.hasStaticPattern());
        assertTrue(indexPattern.hasDynamicPattern());
        assertFalse(indexPattern.isEmpty());

        assertTrue(indexPattern.matches("index_current_year", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("index_next_year", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test(expected = PrivilegesEvaluationException.class)
    public void dateMathIndex_invalid() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("<index_year_{now/y{yyyy}>");
        indexPattern.matches("index_year_" + CURRENT_YEAR, ctx(), INDEX_METADATA.getIndicesLookup());
    }

    @Test
    public void templatedIndex() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("index_${attrs.a11}");
        assertFalse(indexPattern.hasStaticPattern());
        assertTrue(indexPattern.hasDynamicPattern());
        assertEquals(indexPattern, indexPattern.dynamicOnly());

        assertTrue(indexPattern.matches("index_a11", ctx(), INDEX_METADATA.getIndicesLookup()));
        assertFalse(indexPattern.matches("index_a12", ctx(), INDEX_METADATA.getIndicesLookup()));
    }

    @Test(expected = PrivilegesEvaluationException.class)
    public void templatedIndex_invalid() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("/index_${attrs.a11}\\/");
        assertFalse(indexPattern.hasStaticPattern());
        assertTrue(indexPattern.hasDynamicPattern());

        indexPattern.matches("whatever", ctx(), INDEX_METADATA.getIndicesLookup());
    }

    @Test
    public void mixed() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("index_${attrs.a11}", "index_a12");
        assertTrue(indexPattern.hasStaticPattern());
        assertTrue(indexPattern.hasDynamicPattern());
        assertFalse(indexPattern.isEmpty());

        assertEquals(WildcardMatcher.from("index_a12"), indexPattern.getStaticPattern());
        assertEquals(IndexPattern.from("index_${attrs.a11}"), indexPattern.dynamicOnly());
        assertEquals("index_a12 index_${attrs.a11}", indexPattern.toString());
    }

    @Test
    public void mixed2() throws Exception {
        IndexPattern indexPattern = IndexPattern.from("<index_year_{now/y{yyyy}}>", "index_a12");
        assertTrue(indexPattern.hasStaticPattern());
        assertTrue(indexPattern.hasDynamicPattern());
        assertFalse(indexPattern.isEmpty());

        assertEquals(WildcardMatcher.from("index_a12"), indexPattern.getStaticPattern());
        assertEquals(IndexPattern.from("<index_year_{now/y{yyyy}}>"), indexPattern.dynamicOnly());
        assertEquals("index_a12 <index_year_{now/y{yyyy}}>", indexPattern.toString());
    }

    @Test
    public void equals() {
        IndexPattern a1 = IndexPattern.from("data_stream_a*");
        IndexPattern a2 = IndexPattern.from("data_stream_a*");
        IndexPattern b = IndexPattern.from("<index_year_{now/y{yyyy}}>", "data_stream_a*");

        assertEquals(a1, a1);
        assertEquals(a1, a2);
        assertNotEquals(a1, b);
        assertFalse(a1.equals(a1.toString()));
    }

    private static PrivilegesEvaluationContext ctx() {
        return MockPrivilegeEvaluationContextBuilder.ctx()
            .action("indices:action/test")
            .attr("attrs.a11", "a11")
            .attr("attrs.a", "a")
            .attr("attrs.year", "year")
            .get();
    }
}
