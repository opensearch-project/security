/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources.api.migrate;

import java.util.Collections;
import java.util.List;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchModule;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.spi.resources.ResourceProvider;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.opensearch.security.resources.ResourceProviderFixtures.ALERTING_INDEX;
import static org.opensearch.security.resources.ResourceProviderFixtures.alertingExtension;
import static org.opensearch.security.resources.ResourceProviderFixtures.extension;
import static org.opensearch.security.resources.ResourceProviderFixtures.provider;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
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
