/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources.api.migrate;

import java.io.IOException;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.get.GetResult;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.seqno.SequenceNumbers;
import org.opensearch.search.SearchModule;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.resources.ResourceVersion;
import org.opensearch.security.resources.api.migrate.MigrateResourceSharingInfoApiAction.SourceDoc;
import org.opensearch.security.resources.api.share.ShareAction;
import org.opensearch.security.resources.settings.ResourceSharingProtectedResourcesSetting;
import org.opensearch.security.resources.sharing.Recipient;
import org.opensearch.security.resources.sharing.Recipients;
import org.opensearch.security.resources.sharing.ShareWith;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.spi.resources.ResourceProvider;
import org.opensearch.transport.client.Client;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.opensearch.security.resources.ResourceProviderFixtures.ALERTING_INDEX;
import static org.opensearch.security.resources.ResourceProviderFixtures.alertingExtension;
import static org.opensearch.security.resources.ResourceProviderFixtures.childProvider;
import static org.opensearch.security.resources.ResourceProviderFixtures.extension;
import static org.opensearch.security.resources.ResourceProviderFixtures.provider;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link MigrateResourceSharingInfoApiAction#classifyDocType} and
 * {@link MigrateResourceSharingInfoApiAction#jsonPointer}.
 */
public class MigrateResourceSharingInfoApiActionTests {

    private ObjectMapper mapper;
    private ResourcePluginInfo resourcePluginInfo;

    @Before
    public void setUp() {
        mapper = new ObjectMapper();
        resourcePluginInfo = new ResourcePluginInfo();
    }

    @Test
    public void classifyResolvesFromFirstTypePath() throws Exception {
        resourcePluginInfo.setResourceSharingExtensions(Set.of(alertingExtension()));
        JsonNode monitorDoc = mapper.readTree("{ \"monitor\": { \"type\": \"monitor\", \"name\": \"m1\" } }");
        assertEquals("monitor", classify(monitorDoc, ALERTING_INDEX));
    }

    @Test
    public void classifyResolvesToTheRegisteredTypeNotTheFieldValue() throws Exception {
        // The workflow provider is registered as "alerting-workflow" while its documents hold "workflow"
        resourcePluginInfo.setResourceSharingExtensions(Set.of(alertingExtension()));
        JsonNode workflowDoc = mapper.readTree("{ \"workflow\": { \"type\": \"workflow\", \"name\": \"w1\" } }");
        assertEquals("alerting-workflow", classify(workflowDoc, ALERTING_INDEX));
    }

    @Test
    public void classifyReturnsNullWhenNoTypePathMatches() throws Exception {
        resourcePluginInfo.setResourceSharingExtensions(Set.of(alertingExtension()));
        JsonNode metadataDoc = mapper.readTree("{ \"metadata\": { \"monitor_id\": \"abc123\" } }");
        assertNull(classify(metadataDoc, ALERTING_INDEX));
    }

    /** The type {@code classifyDocType} migrates {@code doc} as, or {@code null}. */
    private String classify(JsonNode doc, String sourceIndex) {
        ResourceProvider provider = MigrateResourceSharingInfoApiAction.classifyDocType(doc, resourcePluginInfo, sourceIndex);
        return provider == null ? null : provider.resourceType();
    }

    @Test
    public void extractWorkspacesReadsAllArrayValues() throws Exception {
        JsonNode doc = mapper.readTree("{ \"workspaces\": [\"ws-a\", \"ws-b\", \"ws-c\"] }");
        assertEquals(java.util.Set.of("ws-a", "ws-b", "ws-c"), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, "workspaces"));
    }

    @Test
    public void extractWorkspacesToleratesSingleScalarValue() throws Exception {
        JsonNode doc = mapper.readTree("{ \"workspaces\": \"ws-only\" }");
        assertEquals(java.util.Set.of("ws-only"), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, "workspaces"));
    }

    @Test
    public void extractWorkspacesReturnsEmptyWhenFieldAbsent() throws Exception {
        JsonNode doc = mapper.readTree("{ \"other\": 1 }");
        assertEquals(Collections.emptySet(), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, "workspaces"));
    }

    @Test
    public void extractWorkspacesIgnoresBlankIdsAndNullField() throws Exception {
        JsonNode doc = mapper.readTree("{ \"workspaces\": [\"ws-a\", \"\"] }");
        assertEquals(java.util.Set.of("ws-a"), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, "workspaces"));
        assertEquals(Collections.emptySet(), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, null));
        assertEquals(Collections.emptySet(), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, ""));
        assertEquals(Collections.emptySet(), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, "  "));
    }

    @Test
    public void extractWorkspacesSupportsDotNotationPath() throws Exception {
        JsonNode doc = mapper.readTree("{ \"meta\": { \"workspaces\": [\"ws-a\"] } }");
        assertEquals(java.util.Set.of("ws-a"), MigrateResourceSharingInfoApiAction.extractWorkspaces(doc, "meta.workspaces"));
    }

    @Test
    public void jsonPointerAcceptsDotNotation() {
        assertEquals("/monitor/user/name", MigrateResourceSharingInfoApiAction.jsonPointer("monitor.user.name"));
    }

    @Test
    public void jsonPointerPreservesLeadingSlash() {
        assertEquals("/monitor/user/name", MigrateResourceSharingInfoApiAction.jsonPointer("/monitor/user/name"));
    }

    @Test
    public void classifyNotificationConfigByItsUntypedProvider() throws Exception {
        // A single-provider index with no typeField (notifications' notification_config) is classified by
        // that provider, so the doc is migrated rather than skipped.
        // Uses a faithful `.opensearch-notifications-config` _source (NotificationConfigDoc.toXContent:
        // metadata + config, no envelope) with the real NotificationConstants tag names.
        JsonNode notifDoc = mapper.readTree(
            "{ \"metadata\": { \"last_updated_time_ms\": 1735689600000, \"created_time_ms\": 1735689600000,"
                + " \"access\": [\"role_a\", \"role_b\"] },"
                + " \"config\": { \"name\": \"channel-1\", \"config_type\": \"slack\", \"is_enabled\": true } }"
        );
        resourcePluginInfo.setResourceSharingExtensions(
            Set.of(extension(provider("notification_config", ".opensearch-notifications-config", null)))
        );
        assertEquals("notification_config", classify(notifDoc, ".opensearch-notifications-config"));
    }

    @Test
    public void nonResolvingUsernamePathYieldsNoOwnerSoMigrationUsesDefaultOwner() throws Exception {
        // Notification config docs have no owner name. The migrate call must still pass a valid,
        // non-empty username_path (an empty "" is rejected by PATH_VALIDATOR#requireNonEmpty), so it
        // is pointed at a path that does not exist on the doc. It resolves to no value (null) and
        // createNewSharingRecords falls back to default_owner, while backend_roles_path
        // "/metadata/access" still yields the legacy access list to share with.
        JsonNode notifDoc = mapper.readTree(
            "{ \"metadata\": { \"last_updated_time_ms\": 1735689600000, \"created_time_ms\": 1735689600000,"
                + " \"access\": [\"role_a\", \"role_b\"] },"
                + " \"config\": { \"name\": \"channel-1\", \"config_type\": \"slack\", \"is_enabled\": true } }"
        );

        // An empty username_path is rejected before extraction, so it cannot be used in the doc example.
        assertThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validatePath("username_path", "", RequestContentValidator.MAX_STRING_LENGTH)
        );

        // A valid, non-resolving path passes validation and yields no owner (-> default_owner).
        RequestContentValidator.validatePath("username_path", "/metadata/owner", RequestContentValidator.MAX_STRING_LENGTH);
        String username = notifDoc.at(MigrateResourceSharingInfoApiAction.jsonPointer("/metadata/owner")).asText(null);
        assertNull(username);

        JsonNode backendRoles = notifDoc.at(MigrateResourceSharingInfoApiAction.jsonPointer("/metadata/access"));
        assertEquals(2, backendRoles.size());
        assertEquals("role_a", backendRoles.get(0).asText());
        assertEquals("role_b", backendRoles.get(1).asText());
    }

    @Test
    public void parentFirstRoundsMigratesEachParentBeforeItsChild() {
        // c's parent is b, b's parent is a, and a's parent is not in the call
        SourceDoc a = doc("a", "folder", "root");
        SourceDoc b = doc("b", "folder", "a");
        SourceDoc c = doc("c", "folder", "b");
        List<List<SourceDoc>> rounds = MigrateResourceSharingInfoApiAction.parentFirstRounds(List.of(c, b, a), type -> "folder");
        assertEquals(List.of(List.of(a), List.of(b), List.of(c)), rounds);
    }

    @Test
    public void parentFirstRoundsPutsACycleInOneRound() {
        SourceDoc x = doc("x", "folder", "y");
        SourceDoc y = doc("y", "folder", "x");
        SourceDoc free = doc("free", "folder", "root");
        List<List<SourceDoc>> rounds = MigrateResourceSharingInfoApiAction.parentFirstRounds(List.of(x, y, free), type -> "folder");
        assertEquals(List.of(List.of(free), List.of(x, y)), rounds);
    }

    @Test
    public void parentFirstRoundsMatchesTheParentByTypeAndId() {
        // The same id in another type is not the parent
        SourceDoc child = doc("p1", "model", "g1");
        SourceDoc unrelated = doc("g1", "model", "g0");
        List<List<SourceDoc>> rounds = MigrateResourceSharingInfoApiAction.parentFirstRounds(List.of(child, unrelated), type -> "group");
        assertEquals(List.of(List.of(child, unrelated)), rounds);
    }

    @Test
    public void unmigratedParentIndexNamesAParentIndexWithNoSharingIndex() {
        resourcePluginInfo.setResourceSharingExtensions(
            Set.of(extension(provider("group", ".groups", null), childProvider("model", ".models", "group")))
        );
        List<SourceDoc> docs = List.of(doc("m1", "model", "g1"));

        assertEquals(
            ".groups",
            MigrateResourceSharingInfoApiAction.unmigratedParentIndex(
                docs,
                type -> MigrateResourceSharingInfoApiAction.registeredParentType(resourcePluginInfo, type),
                resourcePluginInfo,
                ".models",
                index -> false
            )
        );
        assertNull(
            MigrateResourceSharingInfoApiAction.unmigratedParentIndex(
                docs,
                type -> MigrateResourceSharingInfoApiAction.registeredParentType(resourcePluginInfo, type),
                resourcePluginInfo,
                ".models",
                index -> true
            )
        );
        // A parent in the source index gets its record in the same call
        assertNull(
            MigrateResourceSharingInfoApiAction.unmigratedParentIndex(
                docs,
                type -> MigrateResourceSharingInfoApiAction.registeredParentType(resourcePluginInfo, type),
                resourcePluginInfo,
                ".groups",
                index -> false
            )
        );
    }

    @Test
    public void unmigratedParentIndexRejectsAParentTypeWithNoIndex() {
        resourcePluginInfo.setResourceSharingExtensions(Set.of(extension(childProvider("model", ".models", "group"))));
        assertThrows(
            IllegalStateException.class,
            () -> MigrateResourceSharingInfoApiAction.unmigratedParentIndex(
                List.of(doc("m1", "model", "g1")),
                type -> MigrateResourceSharingInfoApiAction.registeredParentType(resourcePluginInfo, type),
                resourcePluginInfo,
                ".models",
                index -> true
            )
        );
    }

    private static SourceDoc doc(String id, String type, String parentId) {
        return new SourceDoc(id, null, List.of(), type, parentId, Set.of(), new ResourceVersion(0, 1));
    }

    // ---------- inherit_from ----------

    @Test
    public void inheritedShareWithMapsEachLevelToTheChildType() throws Exception {
        registerLevels("child", "child_read", "child_full");
        ShareWith parent = new ShareWith(new HashMap<>(Map.of("group_read", users("alice"), "child_read", users("bob"))), "group_read");

        ShareWith inherited = MigrateResourceSharingInfoApiAction.inheritedShareWith(
            parent,
            Map.of("group_read", "child_read"),
            "child",
            resourcePluginInfo
        );

        assertEquals(Set.of("child_read"), inherited.getSharingInfo().keySet());
        assertEquals(Set.of("alice", "bob"), inherited.atAccessLevel("child_read").getRecipientsByType(Recipient.USERS));
        assertEquals("child_read", inherited.getGeneralAccess());
        // The parent record is read once for all of its children, so the copy must leave it as it was
        assertEquals(Set.of("alice"), parent.atAccessLevel("group_read").getRecipientsByType(Recipient.USERS));
    }

    @Test
    public void inheritedShareWithRejectsALevelTheChildTypeDoesNotHave() throws Exception {
        registerLevels("child", "child_read", "child_full");
        ShareWith parent = new ShareWith(new HashMap<>(Map.of("group_read", users("alice"))));

        IllegalArgumentException e = assertThrows(
            IllegalArgumentException.class,
            () -> MigrateResourceSharingInfoApiAction.inheritedShareWith(parent, Map.of(), "child", resourcePluginInfo)
        );
        assertTrue(e.getMessage(), e.getMessage().contains("inherit_from.access_levels"));
    }

    @Test
    public void inheritedShareWithRejectsGeneralAccessThatCanShare() throws Exception {
        registerLevels("child", "child_read", "child_full");
        ShareWith parent = new ShareWith(new HashMap<>(), "group_full");

        assertThrows(
            IllegalArgumentException.class,
            () -> MigrateResourceSharingInfoApiAction.inheritedShareWith(
                parent,
                Map.of("group_full", "child_full"),
                "child",
                resourcePluginInfo
            )
        );
    }

    @Test
    public void inheritFromNeedsARegisteredTypeAndAnIdPath() throws Exception {
        resourcePluginInfo.setResourceSharingExtensions(
            Set.of(extension(provider("group", ".groups", null), provider("unprotected", ".unprotected", null)))
        );
        resourcePluginInfo.setProtectedTypesSetting(protectedTypes("group"));
        ObjectMapper mapper = new ObjectMapper();

        assertNull(MigrateResourceSharingInfoApiAction.InheritFrom.parse(null, resourcePluginInfo));
        // A registered type can be the source before it is protected
        assertEquals(
            "unprotected",
            MigrateResourceSharingInfoApiAction.InheritFrom.parse(
                mapper.readTree("{\"resource_type\":\"unprotected\",\"id_path\":\"/x\"}"),
                resourcePluginInfo
            ).resourceType()
        );
        assertEquals(
            new MigrateResourceSharingInfoApiAction.InheritFrom("group", "/group_id", Map.of("a", "b")),
            MigrateResourceSharingInfoApiAction.InheritFrom.parse(
                mapper.readTree("{\"resource_type\":\"group\",\"id_path\":\"/group_id\",\"access_levels\":{\"a\":\"b\"}}"),
                resourcePluginInfo
            )
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> MigrateResourceSharingInfoApiAction.InheritFrom.parse(
                mapper.readTree("{\"resource_type\":\"group\"}"),
                resourcePluginInfo
            )
        );
        for (String invalid : List.of(
            "{\"resource_type\":\"other\",\"id_path\":\"/x\"}",
            "{\"resource_type\":\"group\",\"id_path\":\"/x\",\"access_level\":{}}",
            "{\"resource_type\":\"group\",\"id_path\":\"/x\",\"access_levels\":\"x\"}",
            "{\"resource_type\":\"group\",\"id_path\":\"/x\",\"access_levels\":{\"a\":{\"b\":1}}}"
        )) {
            assertThrows(
                invalid,
                IllegalArgumentException.class,
                () -> MigrateResourceSharingInfoApiAction.InheritFrom.parse(mapper.readTree(invalid), resourcePluginInfo)
            );
        }
    }

    @Test
    public void inheritedShareWithSkipsALevelWithNoRecipients() throws Exception {
        registerLevels("child", "child_read", "child_full");
        ShareWith parent = new ShareWith(new HashMap<>(Map.of("group_only", users(), "child_read", users("bob"))));

        ShareWith inherited = MigrateResourceSharingInfoApiAction.inheritedShareWith(parent, Map.of(), "child", resourcePluginInfo);

        assertEquals(Set.of("child_read"), inherited.getSharingInfo().keySet());
    }

    private static OpensearchDynamicSetting<List<String>> protectedTypes(String... types) {
        return new OpensearchDynamicSetting<>(ResourceSharingProtectedResourcesSetting.PROTECTED_TYPES, List.of(types)) {
        };
    }

    private void registerLevels(String type, String readLevel, String fullLevel) throws Exception {
        resourcePluginInfo.registerAccessLevels(
            type,
            SecurityDynamicConfiguration.fromYaml(
                readLevel
                    + ":\n  allowed_actions:\n    - \"child:get\"\n"
                    + fullLevel
                    + ":\n  allowed_actions:\n    - \"child:*\"\n    - \""
                    + ShareAction.NAME
                    + "\"\n",
                CType.ACTIONGROUPS
            ),
            readLevel
        );
    }

    private static Recipients users(String... names) {
        return new Recipients(new HashMap<>(Map.of(Recipient.USERS, new HashSet<>(Set.of(names)))));
    }

    @Test
    public void existingDocumentsNamesTheParentsThatExist() throws Exception {
        Client client = mock(Client.class);
        PlainActionFuture<MultiGetResponse> future = new PlainActionFuture<>();
        future.onResponse(new MultiGetResponse(new MultiGetItemResponse[] { item("g1", true), item("g2", false) }));
        when(client.multiGet(any(MultiGetRequest.class))).thenReturn(future);

        assertEquals(
            Set.of("g1"),
            MigrateResourceSharingInfoApiAction.existingDocuments(".groups", List.of("g1", "g2"), client, new ThreadContext(Settings.EMPTY))
        );
    }

    @Test
    public void existingDocumentsFailsOnAParentThatCannotBeRead() {
        Client client = mock(Client.class);
        PlainActionFuture<MultiGetResponse> future = new PlainActionFuture<>();
        future.onResponse(
            new MultiGetResponse(
                new MultiGetItemResponse[] {
                    new MultiGetItemResponse(null, new MultiGetResponse.Failure(".groups", "g1", new IOException("x"))) }
            )
        );
        when(client.multiGet(any(MultiGetRequest.class))).thenReturn(future);

        assertThrows(
            IOException.class,
            () -> MigrateResourceSharingInfoApiAction.existingDocuments(".groups", List.of("g1"), client, new ThreadContext(Settings.EMPTY))
        );
    }

    private static MultiGetItemResponse item(String id, boolean exists) {
        GetResult result = exists
            ? new GetResult(".groups", id, 0, 1, 1, true, null, null, null)
            : new GetResult(
                ".groups",
                id,
                SequenceNumbers.UNASSIGNED_SEQ_NO,
                SequenceNumbers.UNASSIGNED_PRIMARY_TERM,
                -1,
                false,
                null,
                null,
                null
            );
        return new MultiGetItemResponse(new GetResponse(result), null);
    }

    @Test
    public void parseDocumentFilterReadsOneQuery() throws Exception {
        QueryBuilder query = MigrateResourceSharingInfoApiAction.parseDocumentFilter(
            xContentRegistry(),
            "{\"bool\": {\"must_not\": {\"exists\": {\"field\": \"chunk_number\"}}}}"
        );
        assertEquals(QueryBuilders.boolQuery().mustNot(QueryBuilders.existsQuery("chunk_number")), query);
    }

    @Test
    public void parseDocumentFilterRejectsTwoQueries() {
        assertThrows(
            Exception.class,
            () -> MigrateResourceSharingInfoApiAction.parseDocumentFilter(
                xContentRegistry(),
                "{\"match_all\": {}, \"exists\": {\"field\": \"x\"}}"
            )
        );
    }

    @Test
    public void parseDocumentFilterRejectsAnUnknownQuery() {
        assertThrows(
            Exception.class,
            () -> MigrateResourceSharingInfoApiAction.parseDocumentFilter(xContentRegistry(), "{\"no_such_query\": {}}")
        );
    }

    @Test
    public void parseDocumentFilterAcceptsTheTypesTheMigrationGuideUses() throws Exception {
        assertEquals(
            QueryBuilders.termQuery("access", "public"),
            MigrateResourceSharingInfoApiAction.parseDocumentFilter(xContentRegistry(), "{\"term\": {\"access\": \"public\"}}")
        );
        MigrateResourceSharingInfoApiAction.parseDocumentFilter(
            xContentRegistry(),
            "{\"constant_score\": {\"filter\": {\"bool\": {\"must\": [{\"ids\": {\"values\": [\"a\"]}},"
                + " {\"terms\": {\"t\": [\"x\"]}}, {\"match_all\": {}}]}}}}"
        );
    }

    @Test
    public void parseDocumentFilterRejectsATypeThatReadsOtherDocuments() {
        for (String query : List.of(
            "{\"terms\": {\"t\": {\"index\": \"other\", \"id\": \"1\", \"path\": \"p\"}}}",
            "{\"bool\": {\"filter\": {\"terms\": {\"t\": {\"index\": \"other\", \"id\": \"1\", \"path\": \"p\"}}}}}",
            "{\"wildcard\": {\"name\": \"a*\"}}",
            "{\"range\": {\"n\": {\"gte\": 1}}}",
            "{\"bool\": {\"must_not\": {\"prefix\": {\"name\": \"a\"}}}}"
        )) {
            IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class,
                () -> MigrateResourceSharingInfoApiAction.parseDocumentFilter(xContentRegistry(), query)
            );
            assertTrue(query, e.getMessage().contains("is not accepted"));
        }
    }

    @Test
    public void typeOutsideIndexNamesAGeneralAccessTypeOfAnotherIndex() {
        resourcePluginInfo.setResourceSharingExtensions(Set.of(extension(provider("a", ".a", null), provider("b", ".b", null))));
        assertEquals("b", MigrateResourceSharingInfoApiAction.typeOutsideIndex(Set.of("b"), resourcePluginInfo, ".a"));
        assertNull(MigrateResourceSharingInfoApiAction.typeOutsideIndex(Set.of("a"), resourcePluginInfo, ".a"));
        assertEquals("unknown", MigrateResourceSharingInfoApiAction.typeOutsideIndex(Set.of("unknown"), resourcePluginInfo, ".a"));
    }

    @Test
    public void failedShardsStopsAMigrationOnAPartialScrollPage() {
        SearchResponse complete = mock(SearchResponse.class);
        SearchResponse partial = mock(SearchResponse.class);
        when(partial.getFailedShards()).thenReturn(2);

        assertNull(MigrateResourceSharingInfoApiAction.failedShards(complete, ".a"));
        assertEquals(
            "Migration stopped: 2 shards failed while reading .a",
            MigrateResourceSharingInfoApiAction.failedShards(partial, ".a")
        );
    }

    private static NamedXContentRegistry xContentRegistry() {
        return new NamedXContentRegistry(new SearchModule(Settings.EMPTY, Collections.emptyList()).getNamedXContents());
    }
}
