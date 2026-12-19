/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file to be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.io.IOException;
import java.util.List;
import java.util.Set;

import org.apache.lucene.document.Document;
import org.apache.lucene.document.Field;
import org.apache.lucene.document.StringField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.LeafReader;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.Query;
import org.apache.lucene.search.TermQuery;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.apache.lucene.store.Directory;
import org.junit.Test;

import org.opensearch.common.CheckedFunction;
import org.opensearch.common.lucene.index.ContentPreservingWrapper;
import org.opensearch.common.lucene.index.OpenSearchDirectoryReader;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.security.compliance.ReadInterceptIndexSearcherWrapper;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.privileges.dlsfls.FieldPrivileges;
import org.opensearch.security.securityconf.impl.v7.RoleV7;
import org.opensearch.security.support.ConfigConstants;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

public class DlsFlsFilterLeafReaderTest {

    private static final String SEARCH_ACTION = "indices:data/read/search[phase/query]";

    @Test
    public void identifiesHybridQueryDlsCompletionState() {
        ThreadContext unmarkedContext = new ThreadContext(Settings.EMPTY);
        ThreadContext filterLevelContext = new ThreadContext(Settings.EMPTY);
        filterLevelContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");
        ThreadContext hybridContext = new ThreadContext(Settings.EMPTY);
        hybridContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED, "true");

        assertThat(DlsFlsFilterLeafReader.isDlsQueryFilterApplied(unmarkedContext), is(false));
        assertThat(DlsFlsFilterLeafReader.isDlsQueryFilterApplied(filterLevelContext), is(false));
        assertThat(DlsFlsFilterLeafReader.isDlsQueryFilterApplied(hybridContext), is(true));
    }

    @Test
    public void appliesDlsToReaderWhenHybridQueryFilterWasApplied() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, true, SEARCH_ACTION), is(true));
    }

    @Test
    public void doesNotApplyDlsToReaderForRegularSearch() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, false, SEARCH_ACTION), is(false));
    }

    @Test
    public void appliesDlsToReaderForSuggestAndParentChildSearches() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(true, false, false, SEARCH_ACTION), is(true));
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, true, false, SEARCH_ACTION), is(true));
    }

    @Test
    public void appliesDlsToReaderForNonSearchActions() {
        assertThat(DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, false, "indices:data/read/get"), is(true));
    }

    @Test
    public void rejectsMissingActionWhenReaderDlsIsNotOtherwiseRequired() {
        assertThrows(AssertionError.class, () -> DlsFlsFilterLeafReader.shouldApplyDlsToReader(false, false, false, null));
    }

    @Test
    public void preservesContentWhenEveryFieldIsAllowedAndNoDlsApplies() throws IOException {
        assertThat(
            preservesContent(FieldPrivileges.FlsRule.ALLOW_ALL, FieldMasking.FieldMaskingRule.ALLOW_ALL, null, GET_ACTION),
            is(true)
        );
    }

    @Test
    public void doesNotPreserveContentUnderAnFlsRule() throws Exception {
        assertThat(preservesContent(flsRule("~secret"), FieldMasking.FieldMaskingRule.ALLOW_ALL, null, SEARCH_ACTION), is(false));
    }

    @Test
    public void doesNotPreserveContentUnderAMaskingRule() throws Exception {
        assertThat(preservesContent(FieldPrivileges.FlsRule.ALLOW_ALL, maskingRule("secret"), null, SEARCH_ACTION), is(false));
    }

    @Test
    public void doesNotPreserveContentWhenDlsNarrowsTheLiveDocuments() throws IOException {
        assertThat(
            preservesContent(FieldPrivileges.FlsRule.ALLOW_ALL, FieldMasking.FieldMaskingRule.ALLOW_ALL, DLS_QUERY, GET_ACTION),
            is(false)
        );
    }

    @Test
    public void preservesContentWhenASearchAppliesDlsInTheQuery() throws IOException {
        assertThat(
            preservesContent(FieldPrivileges.FlsRule.ALLOW_ALL, FieldMasking.FieldMaskingRule.ALLOW_ALL, DLS_QUERY, SEARCH_ACTION),
            is(true)
        );
    }

    @Test
    public void showsSegmentContentThroughTheWholeReaderChain() throws Exception {
        CheckedFunction<DirectoryReader, DirectoryReader, IOException> readHistory = new ReadInterceptIndexSearcherWrapper(
            index -> true,
            shardId -> null
        );
        CheckedFunction<DirectoryReader, DirectoryReader, IOException> allowAll = in -> dlsFlsReader(
            in,
            FieldPrivileges.FlsRule.ALLOW_ALL,
            FieldMasking.FieldMaskingRule.ALLOW_ALL,
            DLS_QUERY,
            SEARCH_ACTION
        );
        FieldPrivileges.FlsRule flsRule = flsRule("~secret");
        CheckedFunction<DirectoryReader, DirectoryReader, IOException> fls = in -> dlsFlsReader(
            in,
            flsRule,
            FieldMasking.FieldMaskingRule.ALLOW_ALL,
            null,
            SEARCH_ACTION
        );

        assertThat("read history wraps the shard reader", wrapsTheLeaf(readHistory), is(true));
        assertThat(showsSegmentContent(readHistory), is(true));
        assertThat(showsSegmentContent(allowAll), is(true));
        assertThat(showsSegmentContent(in -> readHistory.apply(allowAll.apply(in))), is(true));
        assertThat(showsSegmentContent(in -> readHistory.apply(fls.apply(in))), is(false));
        assertThat(showsSegmentContent(EmptyFilterLeafReader.EmptyDirectoryReader::new), is(false));
    }

    private static final String GET_ACTION = "indices:data/read/get";
    private static final Query DLS_QUERY = new TermQuery(new Term("dept", "cardiology"));

    private static FieldPrivileges.FlsRule flsRule(String rule) throws Exception {
        RoleV7.Index role = new RoleV7.Index();
        role.setFls(List.of(rule));
        return FieldPrivileges.FlsRule.from(role);
    }

    private static FieldMasking.FieldMaskingRule maskingRule(String field) throws Exception {
        return FieldMasking.FieldMaskingRule.of(FieldMasking.Config.DEFAULT, field);
    }

    private static boolean preservesContent(
        FieldPrivileges.FlsRule flsRule,
        FieldMasking.FieldMaskingRule fmRule,
        Query dlsQuery,
        String action
    ) throws IOException {
        try (Directory directory = directory(); DirectoryReader in = DirectoryReader.open(directory)) {
            DirectoryReader reader = dlsFlsReader(in, flsRule, fmRule, dlsQuery, action);
            return ((ContentPreservingWrapper) reader.leaves().get(0).reader()).preservesDelegateContent();
        }
    }

    /** Whether the leaf of a one-segment shard reader, wrapped as the plugin wraps it, shows its segment unchanged. */
    private static boolean showsSegmentContent(CheckedFunction<DirectoryReader, DirectoryReader, IOException> wrapper) throws IOException {
        try (
            Directory directory = directory();
            DirectoryReader in = OpenSearchDirectoryReader.wrap(DirectoryReader.open(directory), new ShardId("idx", "_na_", 0))
        ) {
            LeafReader leaf = wrapper.apply(in).leaves().get(0).reader();
            return ContentPreservingWrapper.showsSegmentContent(leaf);
        }
    }

    /** Whether a wrapper replaces the leaf of a one-segment shard reader, rather than return the reader as it is. */
    private static boolean wrapsTheLeaf(CheckedFunction<DirectoryReader, DirectoryReader, IOException> wrapper) throws IOException {
        try (
            Directory directory = directory();
            DirectoryReader in = OpenSearchDirectoryReader.wrap(DirectoryReader.open(directory), new ShardId("idx", "_na_", 0))
        ) {
            return wrapper.apply(in).leaves().get(0).reader() != in.leaves().get(0).reader();
        }
    }

    private static DirectoryReader dlsFlsReader(
        DirectoryReader in,
        FieldPrivileges.FlsRule flsRule,
        FieldMasking.FieldMaskingRule fmRule,
        Query dlsQuery,
        String action
    ) throws IOException {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME, action);
        return new DlsFlsFilterLeafReader.DlsFlsDirectoryReader(
            in,
            flsRule,
            dlsQuery,
            null,
            threadContext,
            null,
            null,
            fmRule,
            new ShardId("idx", "_na_", 0),
            Set.of("_id")
        );
    }

    private static Directory directory() throws IOException {
        Directory directory = new ByteBuffersDirectory();
        try (IndexWriter writer = new IndexWriter(directory, new IndexWriterConfig())) {
            for (String dept : new String[] { "cardiology", "oncology" }) {
                Document document = new Document();
                document.add(new StringField("dept", dept, Field.Store.YES));
                document.add(new StringField("secret", "s-" + dept, Field.Store.YES));
                writer.addDocument(document);
            }
        }
        return directory;
    }
}
