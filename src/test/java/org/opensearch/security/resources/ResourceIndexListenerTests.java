/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.apache.lucene.document.Field;
import org.apache.lucene.document.SortedSetDocValuesField;
import org.apache.lucene.document.StringField;
import org.apache.lucene.index.IndexableField;
import org.apache.lucene.util.BytesRef;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.admin.indices.exists.indices.IndicesExistsRequest;
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexRequestBuilder;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.action.update.UpdateRequestBuilder;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.index.engine.Engine;
import org.opensearch.index.get.GetResult;
import org.opensearch.index.mapper.KeywordFieldMapper;
import org.opensearch.index.mapper.ParseContext;
import org.opensearch.index.mapper.ParsedDocument;
import org.opensearch.index.seqno.SequenceNumbers;
import org.opensearch.security.resources.settings.ResourceSharingFeatureFlagSetting;
import org.opensearch.security.resources.settings.ResourceSharingProtectedResourcesSetting;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.spi.resources.ResourceProvider;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;

import org.mockito.Answers;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests that {@link ResourceIndexListener} creates a sharing record only for a document of a registered, protected type,
 * and restores visibility after a write to an existing resource.
 */
public class ResourceIndexListenerTests {

    private static final String INDEX = ResourceProviderFixtures.ALERTING_INDEX;
    private static final String SHARING_INDEX = ResourceSharingIndexHandler.getSharingIndex(INDEX);
    private static final String PRINCIPALS = ResourceSharingIndexHandler.ALL_SHARED_PRINCIPALS_FIELD;

    private Client client;
    private IndexRequestBuilder records;
    private ResourcePluginInfo resourcePluginInfo;
    private ResourceIndexListener listener;

    @Before
    public void setUp() {
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        threadContext.putPersistent(
            ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER,
            new User("alice", ImmutableSet.of(), ImmutableSet.of(), null, ImmutableMap.of(), false)
        );
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);

        // The handler builds its request through prepareIndex(...).set...().request(); setId shows which resource it was for
        client = mock(Client.class);
        records = mock(IndexRequestBuilder.class, Answers.RETURNS_SELF);
        when(records.request()).thenReturn(mock(IndexRequest.class));
        when(client.prepareIndex(any())).thenReturn(records);
        // The sharing index already exists, so the handler writes the record without creating it
        AdminClient adminClient = mock(AdminClient.class);
        IndicesAdminClient indicesAdminClient = mock(IndicesAdminClient.class);
        when(client.admin()).thenReturn(adminClient);
        when(adminClient.indices()).thenReturn(indicesAdminClient);
        doAnswer(inv -> {
            ActionListener<IndicesExistsResponse> l = inv.getArgument(1);
            l.onResponse(new IndicesExistsResponse(true));
            return null;
        }).when(indicesAdminClient).exists(any(IndicesExistsRequest.class), any());

        resourcePluginInfo = new ResourcePluginInfo();
        resourcePluginInfo.setProtectedTypesSetting(setting(List.of("monitor", "alerting-workflow")));
        resourcePluginInfo.setResourceSharingExtensions(Set.of(ResourceProviderFixtures.alertingExtension()));

        listener = new ResourceIndexListener(threadPool, client, resourcePluginInfo, booleanSetting(true));
    }

    @Test
    public void createsARecordForAProtectedType() {
        create("workflow-1", new StringField("workflow.type", "workflow", Field.Store.NO));

        verify(client).prepareIndex(SHARING_INDEX);
        verify(records).setId("workflow-1");
    }

    /**
     * A new resource's field write starts from the version its create produced, without reading it.
     */
    @Test
    public void aCreateWritesVisibilityFromTheVersionItWrote() {
        doAnswer(inv -> {
            ActionListener<IndexResponse> l = inv.getArgument(1);
            l.onResponse(mock(IndexResponse.class));
            return null;
        }).when(client).index(any(IndexRequest.class), any());
        List<String> readIndices = stubRecordRead();
        UpdateRequestBuilder visibility = stubVisibilityUpdate();

        Engine.IndexResult result = mock(Engine.IndexResult.class);
        when(result.isCreated()).thenReturn(true);
        when(result.getSeqNo()).thenReturn(9L);
        when(result.getTerm()).thenReturn(2L);
        listener.postIndex(
            new ShardId(INDEX, "uuid", 0),
            indexOp("workflow-1", new StringField("workflow.type", "workflow", Field.Store.NO)),
            result
        );

        assertFalse("the resource document's version must not be read", readIndices.contains(INDEX));
        verify(visibility).setIfSeqNo(9L);
        verify(visibility).setIfPrimaryTerm(2L);
    }

    @Test
    public void createsNoRecordForADocumentOfNoRegisteredType() {
        create("metadata-1", new StringField("metadata.monitor_id", "monitor-1", Field.Store.NO));

        verify(client, never()).prepareIndex(any());
    }

    /**
     * A write to an existing resource restores its visibility from the version that write produced, without reading it.
     */
    @Test
    public void anUpdateRestoresVisibilityFromTheVersionItWrote() {
        stubRecordRead();
        UpdateRequestBuilder visibility = stubVisibilityUpdate();

        update("workflow-1", Engine.Result.Type.SUCCESS, 9L, 2L);

        verify(visibility).setIfSeqNo(9L);
        verify(visibility).setIfPrimaryTerm(2L);
    }

    /** The visibility restore and the workspace reconcile share one read of the sharing record. */
    @Test
    public void anUpdateReadsTheSharingRecordOnce() {
        List<String> readIndices = stubRecordRead();
        stubVisibilityUpdate();

        update("workflow-1", Engine.Result.Type.SUCCESS, 9L, 2L);

        assertEquals(List.of(SHARING_INDEX), readIndices);
    }

    /** A document that already holds the principals the record allows is not written again. */
    @Test
    public void anUpdateThatKeepsThePrincipalsDoesNotRewriteThem() {
        stubRecordRead();
        stubVisibilityUpdate();

        update("workflow-1", Engine.Result.Type.SUCCESS, 9L, 2L, new StringField(PRINCIPALS, "user:alice", Field.Store.NO));

        verify(client, never()).prepareUpdate(eq(INDEX), any());
        // Default providers opt out of workspacesField(), so an update that keeps the principals does not rewrite
        // the sharing record either.
        verify(client, never()).prepareUpdate(eq(SHARING_INDEX), any());
    }

    /** A provider that opts in still copies the document's workspaces onto the sharing record after an update. */
    @Test
    public void anUpdateReconcilesWorkspacesWhenTheProviderDeclaresTheField() {
        resourcePluginInfo.setResourceSharingExtensions(Set.of(workspaceAwareAlertingExtension()));
        stubRecordRead();
        stubVisibilityUpdate();

        update("workflow-1", Engine.Result.Type.SUCCESS, 9L, 2L, new StringField(PRINCIPALS, "user:alice", Field.Store.NO));

        verify(client, never()).prepareUpdate(eq(INDEX), any());
        verify(client).prepareUpdate(eq(SHARING_INDEX), any());
    }

    /** A document whose principals differ from the record's is written, including one that adds to the allowed ones. */
    @Test
    public void anUpdateThatChangesThePrincipalsRewritesThem() {
        stubRecordRead();
        stubVisibilityUpdate();

        update("workflow-1", Engine.Result.Type.SUCCESS, 9L, 2L, new StringField(PRINCIPALS, "user:bob", Field.Store.NO));
        update(
            "workflow-1",
            Engine.Result.Type.SUCCESS,
            10L,
            2L,
            new StringField(PRINCIPALS, "user:alice", Field.Store.NO),
            new StringField(PRINCIPALS, "user:bob", Field.Store.NO)
        );

        verify(client, times(2)).prepareUpdate(eq(INDEX), any());
    }

    /** A keyword field carries each value as an indexed term and as a doc value; both read as one set of principals. */
    @Test
    public void keywordPrincipalsThatMatchTheRecordAreNotRewritten() {
        stubRecordRead(
            "{\"resource_id\":\"workflow-1\",\"created_by\":{\"user\":\"alice\"},\"share_with\":{\"read_only\":{\"users\":[\"bob\"]}}}"
        );
        stubVisibilityUpdate();

        update(
            "workflow-1",
            Engine.Result.Type.SUCCESS,
            9L,
            2L,
            keywordTerm("user:alice"),
            new SortedSetDocValuesField(PRINCIPALS, new BytesRef("user:alice")),
            keywordTerm("user:bob"),
            new SortedSetDocValuesField(PRINCIPALS, new BytesRef("user:bob"))
        );

        verify(client, never()).prepareUpdate(eq(INDEX), any());
    }

    private static IndexableField keywordTerm(String value) {
        return new Field(PRINCIPALS, new BytesRef(value), KeywordFieldMapper.Defaults.FIELD_TYPE);
    }

    @Test
    public void aFailedWriteReadsTheVersion() {
        List<String> readIndices = stubRecordRead();

        update("workflow-1", Engine.Result.Type.FAILURE, 9L, 2L);

        assertEquals("the version is read before the record", INDEX, readIndices.get(0));
    }

    @Test
    public void aWriteWithoutAnAssignedSeqNoReadsTheVersion() {
        List<String> readIndices = stubRecordRead();

        update("workflow-1", Engine.Result.Type.SUCCESS, SequenceNumbers.UNASSIGNED_SEQ_NO, 0L);

        assertEquals("the version is read before the record", INDEX, readIndices.get(0));
    }

    /** A failed write did not change the document, so its parent id must not reach the sharing record. */
    @Test
    public void aFailedWriteDoesNotMoveTheParent() {
        String childIndex = ".children";
        resourcePluginInfo.setProtectedTypesSetting(setting(List.of("monitor", "alerting-workflow", "child")));
        resourcePluginInfo.setResourceSharingExtensions(
            Set.of(ResourceProviderFixtures.alertingExtension(), ResourceProviderFixtures.extension(childProvider(childIndex)))
        );
        List<String> readIndices = stubRecordRead(
            "{\"resource_id\":\"child-1\",\"created_by\":{\"user\":\"alice\"},\"parent_type\":\"group\",\"parent_id\":\"g1\"}"
        );
        Engine.IndexResult result = mock(Engine.IndexResult.class);
        when(result.isCreated()).thenReturn(false);
        when(result.getResultType()).thenReturn(Engine.Result.Type.FAILURE);
        when(result.getSeqNo()).thenReturn(9L);
        when(result.getTerm()).thenReturn(2L);

        listener.postIndex(
            new ShardId(childIndex, "_na_", 0),
            indexOp("child-1", new StringField("group_id", "g2", Field.Store.NO)),
            result
        );

        // The visibility restore reads the record once; a parent reconcile would read it a second time
        String sharingIndex = ResourceSharingIndexHandler.getSharingIndex(childIndex);
        assertEquals(1, readIndices.stream().filter(sharingIndex::equals).count());
    }

    /** A provider whose untyped resources are children of {@code group}, with the parent id in {@code group_id}. */
    private static ResourceProvider childProvider(String index) {
        return new ResourceProvider() {
            @Override
            public String resourceType() {
                return "child";
            }

            @Override
            public String resourceIndexName() {
                return index;
            }

            @Override
            public String parentType() {
                return "group";
            }

            @Override
            public String parentIdField() {
                return "group_id";
            }
        };
    }

    private UpdateRequestBuilder stubVisibilityUpdate() {
        UpdateRequestBuilder visibility = mock(UpdateRequestBuilder.class, Answers.RETURNS_SELF);
        when(visibility.request()).thenReturn(mock(UpdateRequest.class));
        when(client.prepareUpdate(any(), any())).thenReturn(visibility);
        return visibility;
    }

    /** Records the index of every GET and answers a sharing-index GET with a record. */
    private List<String> stubRecordRead() {
        return stubRecordRead("{\"resource_id\":\"workflow-1\",\"created_by\":{\"user\":\"alice\"}}");
    }

    /** Records the index of every GET and answers resource-version and sharing-index GETs. */
    private List<String> stubRecordRead(String json) {
        List<String> readIndices = new ArrayList<>();
        doAnswer(inv -> {
            GetRequest request = inv.getArgument(0);
            readIndices.add(request.index());
            ActionListener<GetResponse> l = inv.getArgument(1);
            GetResult result = mock(GetResult.class);
            when(result.isExists()).thenReturn(true);
            when(result.getSeqNo()).thenReturn(9L);
            when(result.getPrimaryTerm()).thenReturn(2L);
            if (request.index().endsWith("-sharing")) {
                when(result.sourceAsString()).thenReturn(json);
                byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
                when(result.sourceRef()).thenReturn(new BytesArray(bytes, 0, bytes.length));
            }
            l.onResponse(new GetResponse(result));
            return null;
        }).when(client).get(any(GetRequest.class), any());
        return readIndices;
    }

    /** Alerting providers that opt in to the sample {@code workspaces} keyword field. */
    private static org.opensearch.security.spi.resources.ResourceSharingExtension workspaceAwareAlertingExtension() {
        return ResourceProviderFixtures.extension(
            workspaceAwareProvider("monitor", "monitor.type"),
            workspaceAwareProvider("alerting-workflow", "workflow.type")
        );
    }

    private static ResourceProvider workspaceAwareProvider(String type, String typeField) {
        return new ResourceProvider() {
            @Override
            public String resourceType() {
                return type;
            }

            @Override
            public String resourceIndexName() {
                return INDEX;
            }

            @Override
            public String typeField() {
                return typeField;
            }

            @Override
            public boolean matchesResource(Function<String, String> fieldValue) {
                if ("alerting-workflow".equals(type)) {
                    return "workflow".equals(fieldValue.apply(typeField));
                }
                return ResourceProvider.super.matchesResource(fieldValue);
            }

            @Override
            public String workspacesField() {
                return "workspaces";
            }
        };
    }

    private void update(String id, Engine.Result.Type resultType, long seqNo, long primaryTerm, IndexableField... extraFields) {
        Engine.IndexResult result = mock(Engine.IndexResult.class);
        when(result.isCreated()).thenReturn(false);
        when(result.getResultType()).thenReturn(resultType);
        when(result.getSeqNo()).thenReturn(seqNo);
        when(result.getTerm()).thenReturn(primaryTerm);

        List<IndexableField> fields = new ArrayList<>(List.of(extraFields));
        fields.add(new StringField("workflow.type", "workflow", Field.Store.NO));
        listener.postIndex(new ShardId(INDEX, "uuid", 0), indexOp(id, fields.toArray(IndexableField[]::new)), result);
    }

    private void create(String id, StringField... fields) {
        Engine.IndexResult result = mock(Engine.IndexResult.class);
        when(result.isCreated()).thenReturn(true);
        when(result.getSeqNo()).thenReturn(0L);
        when(result.getTerm()).thenReturn(1L);

        listener.postIndex(new ShardId(INDEX, "uuid", 0), indexOp(id, fields), result);
    }

    private static Engine.Index indexOp(String id, IndexableField... fields) {
        ParseContext.Document rootDoc = new ParseContext.Document();
        for (IndexableField field : fields) {
            rootDoc.add(field);
        }
        ParsedDocument parsedDoc = mock(ParsedDocument.class);
        when(parsedDoc.rootDoc()).thenReturn(rootDoc);
        Engine.Index index = mock(Engine.Index.class);
        when(index.id()).thenReturn(id);
        when(index.parsedDoc()).thenReturn(parsedDoc);
        when(index.origin()).thenReturn(Engine.Operation.Origin.PRIMARY);
        return index;
    }

    private static OpensearchDynamicSetting<List<String>> setting(List<String> protectedTypes) {
        return new OpensearchDynamicSetting<>(ResourceSharingProtectedResourcesSetting.PROTECTED_TYPES, protectedTypes) {
        };
    }

    private static OpensearchDynamicSetting<Boolean> booleanSetting(boolean value) {
        return new OpensearchDynamicSetting<>(ResourceSharingFeatureFlagSetting.RESOURCE_SHARING_ENABLED, value) {
        };
    }
}
