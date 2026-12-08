/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file to be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.util.Map;
import java.util.Set;

import org.apache.lucene.document.Document;
import org.apache.lucene.document.StoredField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.LeafReader;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.apache.lucene.store.Directory;
import org.apache.lucene.util.BytesRef;
import org.junit.Test;

import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.index.Index;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.index.IndexService;
import org.opensearch.index.mapper.Uid;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.compliance.ComplianceConfig;
import org.opensearch.security.support.ConfigConstants;

import static org.junit.Assert.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class DlsFlsFilterLeafReaderComplianceTest {
    private static final String INDEX_NAME = "test-idx";
    private static final Index INDEX = new Index(INDEX_NAME, "uuid");
    private static final ShardId SHARD_ID = new ShardId(INDEX, 0);

    @Test
    public void readHistoryKeepsStringStoredFields() throws Exception {
        try (Directory directory = new ByteBuffersDirectory(); IndexWriter writer = new IndexWriter(directory, new IndexWriterConfig())) {
            Document document = new Document();
            document.add(new StoredField("_id", Uid.encodeId("1")));
            document.add(new StoredField("_routing", "r1"));
            document.add(new StoredField("body", "hello world"));
            document.add(new StoredField("tag", new BytesRef("hello")));
            writer.addDocument(document);

            try (DirectoryReader directoryReader = DirectoryReader.open(writer)) {
                AuditLog auditLog = auditLogWithReadHistoryEnabled();
                DlsFlsFilterLeafReader reader = wrap(directoryReader.leaves().get(0).reader(), auditLog);

                Document read = reader.storedFields().document(0);

                assertEquals("r1", read.get("_routing"));
                assertEquals("hello world", read.get("body"));
                assertEquals(new BytesRef("hello"), read.getBinaryValue("tag"));
                verify(auditLog).logDocumentRead(
                    INDEX_NAME,
                    "1",
                    SHARD_ID,
                    Map.of("_routing", "r1", "body", "hello world", "tag", "hello")
                );
            }
        }
    }

    private static AuditLog auditLogWithReadHistoryEnabled() {
        ComplianceConfig complianceConfig = mock(ComplianceConfig.class);
        when(complianceConfig.readHistoryEnabledForIndex(INDEX_NAME)).thenReturn(true);
        when(complianceConfig.readHistoryEnabledForField(eq(INDEX_NAME), anyString())).thenReturn(true);
        AuditLog auditLog = mock(AuditLog.class);
        when(auditLog.getComplianceConfig()).thenReturn(complianceConfig);
        return auditLog;
    }

    private static DlsFlsFilterLeafReader wrap(LeafReader leaf, AuditLog auditLog) {
        IndexService indexService = mock(IndexService.class);
        when(indexService.index()).thenReturn(INDEX);
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.getSettings()).thenReturn(Settings.EMPTY);
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME, "indices:data/read/get");
        return new DlsFlsFilterLeafReader(
            leaf,
            Set.of(),
            null,
            indexService,
            threadContext,
            clusterService,
            auditLog,
            Set.of(),
            SHARD_ID,
            new Salt(new byte[16]),
            Set.of("_id", "_routing", "_source")
        );
    }
}
