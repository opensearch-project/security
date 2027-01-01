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

package org.opensearch.sample.resource.securityapis;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;
import org.apache.http.HttpStatus;
import org.awaitility.Awaitility;
import org.junit.After;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.Version;
import org.opensearch.plugins.PluginInfo;
import org.opensearch.sample.SampleResourcePlugin;
import org.opensearch.sample.resource.TestUtils;
import org.opensearch.security.OpenSearchSecurityPlugin;
import org.opensearch.security.resources.sharing.Recipient;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.matcher.RestMatchers;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.opensearch.sample.resource.TestUtils.LIMITED_ACCESS_USER;
import static org.opensearch.sample.resource.TestUtils.RESOURCE_SHARING_MIGRATION_ENDPOINT;
import static org.opensearch.sample.resource.TestUtils.SAMPLE_RESOURCE_CREATE_ENDPOINT;
import static org.opensearch.sample.resource.TestUtils.SAMPLE_RESOURCE_GET_ENDPOINT;
import static org.opensearch.sample.resource.TestUtils.SAMPLE_RESOURCE_GROUP_CREATE_ENDPOINT;
import static org.opensearch.sample.resource.TestUtils.SAMPLE_RESOURCE_GROUP_GET_ENDPOINT;
import static org.opensearch.sample.resource.TestUtils.SECURITY_SHARE_ENDPOINT;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_missingBackendRoles;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_missingDefaultAccessLevel;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_missingDefaultOwner;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_missingSourceIndex;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_missingUserName;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_valid;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_valid_withParent;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_valid_withSpecifiedAccessLevel;
import static org.opensearch.sample.resource.TestUtils.migrationPayload_withQuery;
import static org.opensearch.sample.resource.TestUtils.putSharingInfoPayload;
import static org.opensearch.sample.utils.Constants.RESOURCE_GROUP_TYPE;
import static org.opensearch.sample.utils.Constants.RESOURCE_INDEX_NAME;
import static org.opensearch.sample.utils.Constants.RESOURCE_TYPE;
import static org.opensearch.sample.utils.Constants.WORKSPACE_TYPE;
import static org.opensearch.security.resources.ResourceSharingIndexHandler.getSharingIndex;
import static org.opensearch.security.support.ConfigConstants.OPENSEARCH_RESOURCE_SHARING_ENABLED;
import static org.opensearch.security.support.ConfigConstants.OPENSEARCH_RESOURCE_SHARING_PROTECTED_TYPES;
import static org.opensearch.security.support.ConfigConstants.SECURITY_RESTAPI_ADMIN_ENABLED;
import static org.opensearch.security.support.ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED;
import static org.opensearch.security.support.ConfigConstants.SECURITY_SYSTEM_INDICES_ENABLED_KEY;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

@RunWith(com.carrotsearch.randomizedtesting.RandomizedRunner.class)
@ThreadLeakScope(ThreadLeakScope.Scope.NONE)
public class MigrateApiTests {

    private static final String RESOURCE_SHARING_INDEX = getSharingIndex(RESOURCE_INDEX_NAME);

    public final static TestSecurityConfig.User MIGRATION_USER = new TestSecurityConfig.User("migration_user").roles(
        new TestSecurityConfig.Role("allaccess").indexPermissions("*").on("*").clusterPermissions("*")
    ).backendRoles("admin");

    public final static TestSecurityConfig.User MIGRATION_USER_REST_ADMIN = new TestSecurityConfig.User("migration_user_rest_admin").roles(
        new TestSecurityConfig.Role("migration_admin").indexPermissions("*").on("*").clusterPermissions("*", "restapi:admin/*")
    ).backendRoles("admin");

    @ClassRule
    public static LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.DEFAULT)
        .plugin(
            new PluginInfo(
                SampleResourcePlugin.class.getName(),
                "classpath plugin",
                "NA",
                Version.CURRENT,
                "1.8",
                SampleResourcePlugin.class.getName(),
                null,
                List.of(OpenSearchSecurityPlugin.class.getName()),
                false
            )
        )
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(MIGRATION_USER, MIGRATION_USER_REST_ADMIN, LIMITED_ACCESS_USER)
        .nodeSettings(
            Map.of(
                SECURITY_SYSTEM_INDICES_ENABLED_KEY,
                true,
                OPENSEARCH_RESOURCE_SHARING_ENABLED,
                true,
                OPENSEARCH_RESOURCE_SHARING_PROTECTED_TYPES,
                List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE),
                SECURITY_RESTAPI_ROLES_ENABLED,
                List.of("user_" + MIGRATION_USER_REST_ADMIN.getName() + "__migration_admin"),
                SECURITY_RESTAPI_ADMIN_ENABLED,
                true
            )
        )
        .build();

    @ClassRule
    public static LocalCluster clusterRestAdminDisabled = new LocalCluster.Builder().clusterManager(ClusterManager.DEFAULT)
        .plugin(
            new PluginInfo(
                SampleResourcePlugin.class.getName(),
                "classpath plugin",
                "NA",
                Version.CURRENT,
                "1.8",
                SampleResourcePlugin.class.getName(),
                null,
                List.of(OpenSearchSecurityPlugin.class.getName()),
                false
            )
        )
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(MIGRATION_USER, MIGRATION_USER_REST_ADMIN)
        .nodeSettings(
            Map.of(
                SECURITY_SYSTEM_INDICES_ENABLED_KEY,
                true,
                OPENSEARCH_RESOURCE_SHARING_ENABLED,
                true,
                OPENSEARCH_RESOURCE_SHARING_PROTECTED_TYPES,
                List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE)
            )
        )
        .build();

    @After
    public void clearIndices() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.delete(RESOURCE_INDEX_NAME);
            client.delete(RESOURCE_SHARING_INDEX);
        }
    }

    @Test
    public void testMigrateAPIWithNormalAdminUser_forbidden() {
        createSampleResource();
        try (TestRestClient client = cluster.getRestClient(MIGRATION_USER)) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            migrateResponse.assertStatusCode(HttpStatus.SC_FORBIDDEN);
        }
    }

    @Test
    public void testMigrateAPIWithRestAdmin_APIAccessDisabled_forbidden() {
        createSampleResource();
        try (TestRestClient client = clusterRestAdminDisabled.getRestClient(MIGRATION_USER_REST_ADMIN)) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            migrateResponse.assertStatusCode(HttpStatus.SC_FORBIDDEN);
        }
    }

    @Test
    public void testMigrateAPIWithRestAdmin_valid() {
        String resourceId = createSampleResource();
        String resourceIdNoUser = createSampleResourceNoUser();
        clearResourceSharingEntries();

        // migrate as rest admin
        try (TestRestClient client = cluster.getRestClient(MIGRATION_USER_REST_ADMIN)) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 2; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner"), equalTo(List.of(resourceIdNoUser)));
        }

        // search records as super-admin
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(2));

            List<ObjectNode> actualHits = new ArrayList<>();
            hitsNode.forEach(node -> actualHits.add(stripReconcileFields((ObjectNode) node)));

            // with custom access level, order-agnostic
            assertThat(
                actualHits,
                containsInAnyOrder(expectedHits(resourceId, resourceIdNoUser, "sample_read_only").toArray(new ObjectNode[0]))
            );

        }
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_valid() {
        String resourceId = createSampleResource();
        String resourceIdNoUser = createSampleResourceNoUser();
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 2; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner"), equalTo(List.of(resourceIdNoUser)));

            TestRestClient.HttpResponse sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(2));

            List<ObjectNode> actualHits = new ArrayList<>();
            hitsNode.forEach(node -> actualHits.add(stripReconcileFields((ObjectNode) node)));

            // with custom access level, order-agnostic
            assertThat(
                actualHits,
                containsInAnyOrder(expectedHits(resourceId, resourceIdNoUser, "sample_read_only").toArray(new ObjectNode[0]))
            );

        }
    }

    @Test
    public void testMigrateReadsNoResourceDocumentBeforeItsFieldWrite() {
        TestUtils.ApiHelper api = new TestUtils.ApiHelper(cluster);
        List<String> ids = List.of(createSampleResource(), createSampleResource());
        clearResourceSharingEntries();

        long before = api.resourceDocumentGets();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid()).assertStatusCode(HttpStatus.SC_OK);
        }
        ids.forEach(api::awaitPrincipals);

        // Each field write is an update, which reads the document itself, and its restore is a NOOP update that does too
        long reads = api.resourceDocumentGets() - before;
        assertThat("resource document GETs during migrate: " + reads, reads, lessThanOrEqualTo(2L * ids.size()));
    }

    @Test
    public void testMigrateTwice_shouldSkipSecondTime() {
        String resourceId = createSampleResource();
        String resourceIdNoUser = createSampleResourceNoUser();
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 2; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner"), equalTo(List.of(resourceIdNoUser)));

            TestRestClient.HttpResponse sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(2));

            final List<ObjectNode> actualHits = new ArrayList<>();
            hitsNode.forEach(node -> actualHits.add(stripReconcileFields((ObjectNode) node)));

            // with custom access level, order-agnostic
            assertThat(
                actualHits,
                containsInAnyOrder(expectedHits(resourceId, resourceIdNoUser, "sample_read_only").toArray(new ObjectNode[0]))
            );

            // execute migrate again
            migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withSpecifiedAccessLevel("sample_read_write")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 0; backfilledExisting 0; skippedNoType 0; skippedExisting 2; failed 0")
            );
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner"), equalTo(List.of(resourceIdNoUser)));

            sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(2));

            final List<ObjectNode> finalActualHits = new ArrayList<>();
            hitsNode.forEach(node -> finalActualHits.add(stripReconcileFields((ObjectNode) node)));

            // default access-level should not have been updated as record was already migrated
            assertThat(
                finalActualHits,
                containsInAnyOrder(expectedHits(resourceId, resourceIdNoUser, "sample_read_only").toArray(new ObjectNode[0]))
            );

        }
    }

    @Test
    public void testLiveIndexingStampsWorkspacesOnSharingRecord() {
        // Creating a resource with a workspaces field stores those workspaces on the sharing record (used by the
        // write-path access-level fan-out). all_shared_principals stays usernames/roles only; read-path visibility
        // filters the resource's own workspaces field in DLS.
        String resourceId = createSampleResourceWithWorkspaces("ws-a", "ws-b");

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            // The sharing record carries the workspaces field (for the write-path fan-out).
            TestRestClient.HttpResponse sharingDoc = client.get(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId);
            sharingDoc.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode ws = (ArrayNode) sharingDoc.bodyAsJsonNode().get("_source").get("workspaces");
            List<String> workspaceIds = new ArrayList<>();
            ws.forEach(n -> workspaceIds.add(n.asString()));
            assertThat(workspaceIds, containsInAnyOrder("ws-a", "ws-b"));

            // all_shared_principals is seeded onto the resource doc asynchronously after the sharing record is
            // created, so poll until it is present. It stays usernames/roles only -- no workspace denormalization.
            Awaitility.await("all_shared_principals seeded on resource doc").untilAsserted(() -> {
                TestRestClient.HttpResponse resourceDoc = client.get(RESOURCE_INDEX_NAME + "/_doc/" + resourceId);
                resourceDoc.assertStatusCode(HttpStatus.SC_OK);
                ArrayNode principals = (ArrayNode) resourceDoc.bodyAsJsonNode().get("_source").get("all_shared_principals");
                List<String> principalList = new ArrayList<>();
                if (principals != null) {
                    principals.forEach(n -> principalList.add(n.asString()));
                }
                assertThat(principalList, containsInAnyOrder("user:" + MIGRATION_USER.getName()));

                // The resource doc keeps its own `workspaces` field -- this is what DLS filters on for read visibility.
                ArrayNode docWs = (ArrayNode) resourceDoc.bodyAsJsonNode().get("_source").get("workspaces");
                List<String> docWorkspaceIds = new ArrayList<>();
                docWs.forEach(n -> docWorkspaceIds.add(n.asString()));
                assertThat(docWorkspaceIds, containsInAnyOrder("ws-a", "ws-b"));
            });
        }
    }

    @Test
    public void testMigrateBackfillsWorkspacesOntoExistingRecord() {
        // A pre-existing sharing record that is out of sync with its source doc (e.g. written while the feature was
        // off, so the listener never reconciled it). Migration must not re-create the record; it must reconcile the
        // record's workspaces to exactly match the source doc -- adding the doc's workspaces and removing stale ones.
        String resourceId = createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            // Put the target workspaces on the source doc. This _update fires the listener, which reconciles the
            // record to [ws-a, ws-b]; wait for that so the next step starts from a known state.
            TestRestClient.HttpResponse update = client.postJson(
                RESOURCE_INDEX_NAME + "/_update/" + resourceId + "?refresh=true",
                "{ \"doc\": { \"workspaces\": [\"ws-a\", \"ws-b\"] } }"
            );
            update.assertStatusCode(HttpStatus.SC_OK);
            Awaitility.await("listener reconciles record to the doc's workspaces").untilAsserted(() -> {
                TestRestClient.HttpResponse rec = client.get(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId);
                rec.assertStatusCode(HttpStatus.SC_OK);
                List<String> recWs = new ArrayList<>();
                ArrayNode arr = (ArrayNode) rec.bodyAsJsonNode().get("_source").get("workspaces");
                if (arr != null) {
                    arr.forEach(n -> recWs.add(n.asString()));
                }
                assertThat(recWs, containsInAnyOrder("ws-a", "ws-b"));
            });

            // Now force the record out of sync by writing a stale set directly to the sharing index (no listener runs
            // on the sharing index), and reset the monotonic guard (workspaces_seq_no) to a low watermark so it
            // resembles a pre-feature record that migration must reconcile to the source doc. Record: [ws-stale];
            // source doc: [ws-a, ws-b].
            TestRestClient.HttpResponse stale = client.postJson(
                RESOURCE_SHARING_INDEX + "/_update/" + resourceId + "?refresh=true",
                "{ \"doc\": { \"workspaces\": [\"ws-stale\"], \"workspaces_seq_no\": -2 } }"
            );
            stale.assertStatusCode(HttpStatus.SC_OK);

            // Migrate: the record exists, so create is skipped; its workspaces differ from the source doc, so it is
            // reconciled (reported as backfilledExisting) rather than skipped.
            TestRestClient.HttpResponse migrateResponse = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 0; backfilledExisting 1; skippedNoType 0; skippedExisting 0; failed 0")
            );

            // The sharing record now matches the source doc exactly -- ws-stale removed, ws-a/ws-b present.
            TestRestClient.HttpResponse sharingDoc = client.get(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId);
            sharingDoc.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode ws = (ArrayNode) sharingDoc.bodyAsJsonNode().get("_source").get("workspaces");
            List<String> workspaceIds = new ArrayList<>();
            ws.forEach(n -> workspaceIds.add(n.asString()));
            assertThat(workspaceIds, containsInAnyOrder("ws-a", "ws-b"));

            // all_shared_principals stays usernames/roles only -- workspace membership is not denormalized here.
            TestRestClient.HttpResponse resourceDoc = client.get(RESOURCE_INDEX_NAME + "/_doc/" + resourceId);
            resourceDoc.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode principals = (ArrayNode) resourceDoc.bodyAsJsonNode().get("_source").get("all_shared_principals");
            List<String> principalList = new ArrayList<>();
            principals.forEach(n -> principalList.add(n.asString()));
            assertThat(principalList, containsInAnyOrder("user:" + MIGRATION_USER.getName()));

            // Idempotency: a second migrate with the same workspaces adds nothing new (skipped, not backfilled).
            TestRestClient.HttpResponse secondMigrate = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            secondMigrate.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                secondMigrate.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 0; backfilledExisting 0; skippedNoType 0; skippedExisting 1; failed 0")
            );
        }
    }

    @Test
    public void testMigrateRepairsVisibilityFromAnExistingRecord() {
        // A record changed without its resource document being rewritten leaves all_shared_principals out of step. A
        // repeated migrate finds the record already there and must rewrite the field from it.
        String resourceId = createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            Awaitility.await("all_shared_principals seeded on resource doc")
                .untilAsserted(() -> assertThat(principalsOf(client, resourceId), containsInAnyOrder("user:" + MIGRATION_USER.getName())));

            // No listener runs on the sharing index, so this changes the record alone
            TestRestClient.HttpResponse drift = client.postJson(
                RESOURCE_SHARING_INDEX + "/_update/" + resourceId + "?refresh=true",
                "{ \"doc\": { \"share_with\": { \"sample_read_only\": { \"users\": [\"bob\"] } } } }"
            );
            drift.assertStatusCode(HttpStatus.SC_OK);
            assertThat(principalsOf(client, resourceId), containsInAnyOrder("user:" + MIGRATION_USER.getName()));

            TestRestClient.HttpResponse migrateResponse = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            String summary = (String) migrateResponse.bodyAsMap().get("summary");
            assertThat(summary, containsString("migrated 0;"));
            assertThat(summary, containsString("failed 0"));

            assertThat(principalsOf(client, resourceId), containsInAnyOrder("user:" + MIGRATION_USER.getName(), "user:bob"));
        }
    }

    private static List<String> principalsOf(TestRestClient client, String resourceId) {
        TestRestClient.HttpResponse resourceDoc = client.get(RESOURCE_INDEX_NAME + "/_doc/" + resourceId);
        resourceDoc.assertStatusCode(HttpStatus.SC_OK);
        List<String> principals = new ArrayList<>();
        ArrayNode field = (ArrayNode) resourceDoc.bodyAsJsonNode().get("_source").get("all_shared_principals");
        if (field != null) {
            field.forEach(n -> principals.add(n.asString()));
        }
        return principals;
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_valid_withSpecifiedAccessLevel() {
        String resourceId = createSampleResource();
        String resourceIdNoUser = createSampleResourceNoUser();
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withSpecifiedAccessLevel("sample_read_write")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 2; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner"), equalTo(List.of(resourceIdNoUser)));

            TestRestClient.HttpResponse sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(2));

            List<ObjectNode> actualHits = new ArrayList<>();
            hitsNode.forEach(node -> actualHits.add(stripReconcileFields((ObjectNode) node)));

            // with default access level, order-agnostic
            assertThat(
                actualHits,
                containsInAnyOrder(expectedHits(resourceId, resourceIdNoUser, "sample_read_write").toArray(new ObjectNode[0]))
            );
        }
    }

    @Test
    public void ttestMigrateAPIWithSuperAdmin_noUser() {
        createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_missingUserName()
            );
            assertThat(migrateResponse, RestMatchers.isBadRequest("/missing_mandatory_keys/keys", "username_path"));
        }
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_noBackendRole() {
        createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_missingBackendRoles()
            );
            assertThat(migrateResponse, RestMatchers.isBadRequest("/missing_mandatory_keys/keys", "backend_roles_path"));
        }
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_noSourceIndex() {
        createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_missingSourceIndex()
            );
            assertThat(migrateResponse, RestMatchers.isBadRequest("/missing_mandatory_keys/keys", "source_index"));
        }
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_noDefaultOwner() {
        createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_missingDefaultOwner()
            );
            assertThat(migrateResponse, RestMatchers.isBadRequest("/missing_mandatory_keys/keys", "default_owner"));
        }
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_noDefaultAccessLevel_usesRegisteredDefault() {
        String resourceId = createSampleResource();
        String resourceIdNoUser = createSampleResourceNoUser();
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            // omit default_access_level entirely — should fall back to sample_read_only from resource-access-levels.yml
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_missingDefaultAccessLevel()
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 2; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );

            TestRestClient.HttpResponse sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(2));

            List<ObjectNode> actualHits = new ArrayList<>();
            hitsNode.forEach(node -> actualHits.add(stripReconcileFields((ObjectNode) node)));

            // registered default is sample_read_only
            assertThat(
                actualHits,
                containsInAnyOrder(expectedHits(resourceId, resourceIdNoUser, "sample_read_only").toArray(new ObjectNode[0]))
            );
        }
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_noDefaultAccessLevel() {
        createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_missingDefaultAccessLevel()
            );
            // default_access_level is optional; sample plugin has sample_read_only registered as default in resource-access-levels.yml
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
        }
    }

    @Test
    public void testMigrateAPIWithSuperAdmin_invalidDefaultAccessLevel() {
        createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withSpecifiedAccessLevel("blah")
            );
            assertThat(
                migrateResponse,
                RestMatchers.isBadRequest(
                    "/message",
                    "Invalid access level blah for resource type ["
                        + RESOURCE_TYPE
                        + "]. Allowed: sample_read_write, sample_read_only, sample_full_access"
                )
            );
        }
    }

    @Test
    public void testMigrateAPI_inputValidation_invalidValues() {
        // Ensure there is at least one resource so migration can proceed to validation
        createSampleResource();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {

            // ------------------------------
            // 1) Invalid username_path (whitespace)
            // ------------------------------
            String invalidUserPathPayload = """
                {
                  "source_index": "%s",
                  "username_path": " /user",
                  "backend_roles_path": "/user/backend_roles",
                  "default_owner": "some_user",
                  "default_access_level": {
                    "%s": "sample_read_only"
                  }
                }
                """.formatted(RESOURCE_INDEX_NAME, RESOURCE_TYPE);

            TestRestClient.HttpResponse response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, invalidUserPathPayload);

            assertThat(response, RestMatchers.isBadRequest("/username_path", "username_path must not contain whitespace"));

            // ------------------------------
            // 2) Invalid backend_roles_path (whitespace)
            // ------------------------------
            String invalidBackendPathPayload = """
                {
                  "source_index": "%s",
                  "username_path": "created_by.user",
                  "backend_roles_path": "created_by. backend_roles",
                  "default_owner": "some_user",
                  "default_access_level": {
                    "%s": "sample_read_only"
                  }
                }
                """.formatted(RESOURCE_INDEX_NAME, RESOURCE_TYPE);

            response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, invalidBackendPathPayload);

            assertThat(response, RestMatchers.isBadRequest("/backend_roles_path", "backend_roles_path must not contain whitespace"));

            // ------------------------------
            // 3) Invalid default_owner (bad characters)
            // ------------------------------
            String invalidDefaultOwnerPayload = """
                {
                  "source_index": "%s",
                  "username_path": "created_by.user",
                  "backend_roles_path": "created_by.backend_roles",
                  "default_owner": "owner name",
                  "default_access_level": {
                    "%s": "sample_read_only"
                  }
                }
                """.formatted(RESOURCE_INDEX_NAME, RESOURCE_TYPE);

            response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, invalidDefaultOwnerPayload);

            assertThat(
                response,
                RestMatchers.isBadRequest("/default_owner", "default_owner contains invalid characters; allowed: A-Z a-z 0-9 _ - :")
            );

            // ------------------------------
            // 4) default_access_level is NOT an object
            // ------------------------------
            String defaultAccessNotObjectPayload = """
                {
                  "source_index": "%s",
                  "username_path": "created_by.user",
                  "backend_roles_path": "created_by.backend_roles",
                  "default_owner": "some_user",
                  "default_access_level": "sample_read_only"
                }
                """.formatted(RESOURCE_INDEX_NAME);

            response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, defaultAccessNotObjectPayload);

            assertThat(response, RestMatchers.isBadRequest("/reason", "Wrong datatype"));
            assertThat(response, RestMatchers.isBadRequest("/default_access_level", "Object expected"));

            // ------------------------------
            // 5) default_access_level is an empty object {}
            // ------------------------------
            String defaultAccessEmptyObjectPayload = """
                {
                  "source_index": "%s",
                  "username_path": "created_by.user",
                  "backend_roles_path": "created_by.backend_roles",
                  "default_owner": "some_user",
                  "default_access_level": { }
                }
                """.formatted(RESOURCE_INDEX_NAME);

            response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, defaultAccessEmptyObjectPayload);

            assertThat(response, RestMatchers.isBadRequest("/default_access_level", "default_access_level cannot be empty"));

            // ------------------------------
            // 6) default_access_level has empty value for a type
            // ------------------------------
            String defaultAccessEmptyValuePayload = """
                {
                  "source_index": "%s",
                  "username_path": "created_by.user",
                  "backend_roles_path": "created_by.backend_roles",
                  "default_owner": "some_user",
                  "default_access_level": {
                    "%s": ""
                  }
                }
                """.formatted(RESOURCE_INDEX_NAME, RESOURCE_TYPE);

            response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, defaultAccessEmptyValuePayload);

            assertThat(
                response,
                RestMatchers.isBadRequest(
                    "/default_access_level",
                    "default_access_level for key [" + RESOURCE_TYPE + "] must be a non-empty string"
                )
            );

            // ------------------------------
            // 7) Invalid source_index (not in protected types)
            // ------------------------------
            String invalidSourceIndexPayload = """
                {
                  "source_index": "some-other-index",
                  "username_path": "created_by.user",
                  "backend_roles_path": "created_by.backend_roles",
                  "default_owner": "some_user",
                  "default_access_level": {
                    "%s": "sample_read_only"
                  }
                }
                """.formatted(RESOURCE_TYPE);

            response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, invalidSourceIndexPayload);

            assertThat(
                response,
                RestMatchers.isBadRequest(
                    "/source_index",
                    "Invalid source_index [some-other-index]. Allowed indices: [" + RESOURCE_INDEX_NAME + "]"
                )
            );

            // ------------------------------
            // 8) Invalid access level value for valid type
            // (this exercises validateAccessLevel + last try/catch)
            // ------------------------------
            String invalidAccessLevelPayload = """
                {
                  "source_index": "%s",
                  "username_path": "created_by.user",
                  "backend_roles_path": "created_by.backend_roles",
                  "default_owner": "some_user",
                  "default_access_level": {
                    "%s": "blah"
                  }
                }
                """.formatted(RESOURCE_INDEX_NAME, RESOURCE_TYPE);

            response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, invalidAccessLevelPayload);

            assertThat(
                response,
                RestMatchers.isBadRequest(
                    "/message",
                    "Invalid access level blah for resource type [sample-resource]. Allowed: sample_read_write, sample_read_only, sample_full_access"
                )
            );
        }
    }

    @Test
    public void testMigrateAPI_withGarbageParentId() {
        // Create a resource whose group_id points to a nonexistent parent
        String garbageGroupId = "nonexistent-group-id-garbage";
        String resourceId = createSampleResourceWithGroup(garbageGroupId);
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            // Migration should succeed — the API does not validate that parent_id exists
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withParent(garbageGroupId)
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 1; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );

            // The sharing record should be created with the garbage parent_id stored as-is
            TestRestClient.HttpResponse sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(1));

            tools.jackson.databind.JsonNode source = hitsNode.get(0).get("_source");
            assertThat(source.get("resource_id").asString(), equalTo(resourceId));
            assertThat(source.get("parent_id").asString(), equalTo(garbageGroupId));
            assertThat(source.get("parent_type").asString(), equalTo(RESOURCE_GROUP_TYPE));

            // Access check for the owner should still work gracefully — the nonexistent parent
            // simply contributes no additional resource IDs, so the resource remains owner-accessible
            TestRestClient.HttpResponse getResponse = client.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + resourceId);
            getResponse.assertStatusCode(HttpStatus.SC_OK);
        }
    }

    @Test
    public void testMigrateAPI_withParentHierarchy() {
        // Create a resource group first, then a resource that belongs to it
        String groupId = createSampleResourceGroup();
        String resourceId = createSampleResourceWithGroup(groupId);
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withParent(groupId)
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 2; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );

            // Verify the sharing record for the resource has parent_type and parent_id set
            TestRestClient.HttpResponse sharingResponse = client.get(RESOURCE_SHARING_INDEX + "/_search");
            sharingResponse.assertStatusCode(HttpStatus.SC_OK);
            ArrayNode hitsNode = (ArrayNode) sharingResponse.bodyAsJsonNode().get("hits").get("hits");
            assertThat(hitsNode.size(), equalTo(2));

            // Find the resource hit (not the group) and verify parent fields
            tools.jackson.databind.JsonNode resourceSource = null;
            for (tools.jackson.databind.JsonNode hit : hitsNode) {
                tools.jackson.databind.JsonNode src = hit.get("_source");
                if (RESOURCE_TYPE.equals(src.get("resource_type").asString())) {
                    resourceSource = src;
                    break;
                }
            }
            assertThat("Expected a sharing record for resource type " + RESOURCE_TYPE, resourceSource != null);
            assertThat(resourceSource.get("resource_id").asString(), equalTo(resourceId));
            assertThat(resourceSource.get("parent_type").asString(), equalTo(RESOURCE_GROUP_TYPE));
            assertThat(resourceSource.get("parent_id").asString(), equalTo(groupId));
        }
    }

    @Test
    public void testMigrateGivesAChildWithNoOwnerItsParentsOwner() {
        String groupId = createSampleResourceGroup();
        String resourceId = createSampleResourceWithGroup(groupId, false);
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            // Keep the group's record, created live with MIGRATION_USER as owner, and remove only the child's
            deleteSharingRecord(client, resourceId);

            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withParent(groupId)
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 1; backfilledExisting 0; skippedNoType 0; skippedExisting 1; failed 0")
            );
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithParentOwner"), equalTo(List.of(resourceId)));
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner").toString(), not(containsString(resourceId)));

            JsonNode record = sharingRecord(client, resourceId);
            assertThat(record.at("/created_by/user").asString(), equalTo(MIGRATION_USER.getName()));
            assertThat(record.get("parent_id").asString(), equalTo(groupId));
            assertThat("A child takes its parent's sharees through parent_id, not a copy", record.get("share_with"), nullValue());
        }
    }

    @Test
    public void testMigrateGivesAChildItsParentsTenant() {
        String groupId = createSampleResourceGroup();
        String resourceId = createSampleResourceWithGroup(groupId, false);
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            setRecordOwner(client, groupId, "group_owner", "team_a");
            deleteSharingRecord(client, resourceId);

            client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid_withParent(groupId))
                .assertStatusCode(HttpStatus.SC_OK);

            JsonNode record = sharingRecord(client, resourceId);
            assertThat(record.at("/created_by/user").asString(), equalTo("group_owner"));
            assertThat(record.get("tenant").asString(), equalTo("team_a"));
        }
    }

    @Test
    public void testMigrateKeepsTheOwnerOfAChildThatHasOne() {
        String groupId = createSampleResourceGroup();
        String resourceId = createSampleResourceWithGroup(groupId, true);
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            setRecordOwner(client, groupId, "group_owner", "team_a");
            deleteSharingRecord(client, resourceId);

            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withParent(groupId)
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithParentOwner"), equalTo(List.of()));

            JsonNode record = sharingRecord(client, resourceId);
            assertThat(record.at("/created_by/user").asString(), equalTo(MIGRATION_USER.getName()));
            assertThat(record.get("tenant"), nullValue());
        }
    }

    @Test
    public void testMigrateDoesNotListAChildWhoseRecordExists() {
        String groupId = createSampleResourceGroup();
        createSampleResourceWithGroup(groupId, false);
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withParent(groupId)
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 0; backfilledExisting 0; skippedNoType 0; skippedExisting 2; failed 0")
            );
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithParentOwner"), equalTo(List.of()));
        }
    }

    @Test
    public void testMigrateWritesAParentRecordBeforeAChildTakesItsOwner() {
        String groupId = createSampleResourceGroup();
        String resourceId = createSampleResourceWithGroup(groupId, false);
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withParent(groupId)
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 2; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );
            // The group has no owner field, so it gets the default owner, and the child takes the group's owner
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner"), equalTo(List.of(groupId)));
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithParentOwner"), equalTo(List.of(resourceId)));
        }
    }

    /** A child takes its parent's owner while neither type is protected. */
    @Test
    public void testMigrateGivesAChildItsParentsOwnerBeforeProtection() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            setProtectedTypes(client, List.of());
            try {
                String groupId = createSampleResourceGroup();
                String resourceId = createSampleResourceWithGroup(groupId, false);
                // The sharing index can be missing before protection, and a record that the listener wrote is not needed
                client.delete(RESOURCE_SHARING_INDEX + "/_doc/" + groupId + "?refresh=true");
                client.delete(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId + "?refresh=true");

                TestRestClient.HttpResponse migrateResponse = client.postJson(
                    RESOURCE_SHARING_MIGRATION_ENDPOINT,
                    migrationPayload_valid_withParent(groupId)
                );
                migrateResponse.assertStatusCode(HttpStatus.SC_OK);
                assertThat(migrateResponse.bodyAsMap().get("resourcesWithParentOwner"), equalTo(List.of(resourceId)));
                assertThat(
                    sharingRecord(client, resourceId).at("/created_by/user").asString(),
                    equalTo(sharingRecord(client, groupId).at("/created_by/user").asString())
                );
            } finally {
                setProtectedTypes(client, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
            }
        }
    }

    @Test
    public void testMigrateGivesTheDefaultOwnerToAChildWhoseParentHasNoRecord() {
        String resourceId = createSampleResourceWithGroup("nonexistent-group-id", false);
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_valid_withParent("nonexistent-group-id")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithDefaultOwner"), equalTo(List.of(resourceId)));
            assertThat(migrateResponse.bodyAsMap().get("resourcesWithParentOwner"), equalTo(List.of()));
            assertThat(sharingRecord(client, resourceId).at("/created_by/user").asString(), equalTo("some_user"));
        }
    }

    /** inherit_from reads the record of a type that is registered but not protected yet. */
    @Test
    public void testMigrateInheritFromAnUnprotectedType() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            setProtectedTypes(client, List.of());
            try {
                String groupId = createSampleResourceGroup();
                client.postJson(
                    RESOURCE_SHARING_MIGRATION_ENDPOINT,
                    migrationPayload_inheritFrom("").replaceFirst(",\\s*\"inherit_from\"[^}]*}", "")
                ).assertStatusCode(HttpStatus.SC_OK);
                String groupOwner = sharingRecord(client, groupId).at("/created_by/user").asString();
                String workspaceId = createWorkspaceInGroup(client, groupId);

                TestRestClient.HttpResponse response = client.postJson(
                    RESOURCE_SHARING_MIGRATION_ENDPOINT,
                    migrationPayload_inheritFrom(", \"access_levels\": {\"sample_group_read_only\": \"workspace_read_only\"}")
                );
                response.assertStatusCode(HttpStatus.SC_OK);
                assertThat(sharingRecord(client, workspaceId).at("/created_by/user").asString(), equalTo(groupOwner));
                assertThat(response.bodyAsMap().get("unprotectedTypes").toString(), containsString(WORKSPACE_TYPE));
            } finally {
                setProtectedTypes(client, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
            }
        }
    }

    @Test
    public void testMigrateInheritFromCopiesTheParentsOwnerAndSharing() {
        String groupId = createSampleResourceGroup();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            String workspaceId = createWorkspaceInGroup(client, groupId);
            setRecordOwner(client, groupId, "group_owner", "team_a");
            setRecordSharing(client, groupId, "{\"sample_group_read_only\":{\"users\":[\"reader\"]}}");

            client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_inheritFrom(", \"access_levels\": {\"sample_group_read_only\": \"workspace_read_only\"}")
            ).assertStatusCode(HttpStatus.SC_OK);

            JsonNode record = sharingRecord(client, workspaceId);
            assertThat(record.at("/created_by/user").asString(), equalTo("group_owner"));
            assertThat(record.get("tenant").asString(), equalTo("team_a"));
            assertThat(record.get("share_with").toString(), equalTo("{\"workspace_read_only\":{\"users\":[\"reader\"]}}"));
            assertThat("inherit_from stores no parent link", record.get("parent_id"), nullValue());
        }
    }

    @Test
    public void testMigrateInheritFromTakesTheRequestedGeneralAccessOverTheParents() {
        String groupId = createSampleResourceGroup();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            String workspaceId = createWorkspaceInGroup(client, groupId);
            setRecordSharing(
                client,
                groupId,
                "{\"sample_group_read_only\":{\"users\":[\"reader\"]},\"general_access\":\"sample_group_read_write\"}"
            );

            String payload = migrationPayload_inheritFrom(
                ", \"access_levels\": {\"sample_group_read_only\": \"workspace_read_only\","
                    + " \"sample_group_read_write\": \"workspace_read_write\"}"
            ).replace("\"inherit_from\"", "\"general_access\": {\"" + WORKSPACE_TYPE + "\": \"workspace_read_only\"}, \"inherit_from\"");
            client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, payload).assertStatusCode(HttpStatus.SC_OK);

            JsonNode shareWith = sharingRecord(client, workspaceId).get("share_with");
            assertThat(shareWith.at("/general_access").asString(), equalTo("workspace_read_only"));
            assertThat(shareWith.at("/workspace_read_only/users/0").asString(), equalTo("reader"));
        }
    }

    @Test
    public void testMigrateInheritFromFailsAChildWhoseParentLevelHasNoCounterpart() {
        String groupId = createSampleResourceGroup();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            String workspaceId = createWorkspaceInGroup(client, groupId);
            setRecordSharing(client, groupId, "{\"sample_group_read_only\":{\"users\":[\"reader\"]}}");

            TestRestClient.HttpResponse response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_inheritFrom(""));
            response.assertStatusCode(HttpStatus.SC_OK);
            assertThat(response.bodyAsMap().get("summary").toString(), containsString("failed 1"));
            client.get(RESOURCE_SHARING_INDEX + "/_doc/" + workspaceId).assertStatusCode(HttpStatus.SC_NOT_FOUND);
        }
    }

    @Test
    public void testMigrateInheritFromGivesTheDefaultOwnerWhenTheSourceIsGone() {
        // An unrelated group makes the sharing index exist before the workspace write, so migrate reads a started shard
        String unrelatedGroupId = createSampleResourceGroup();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            Awaitility.await().until(() -> client.get(RESOURCE_SHARING_INDEX + "/_doc/" + unrelatedGroupId).getStatusCode(), equalTo(200));
            String workspaceId = createWorkspaceInGroup(client, "nonexistent-group-id");

            TestRestClient.HttpResponse response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_inheritFrom(""));
            response.assertStatusCode(HttpStatus.SC_OK);
            assertThat(response.bodyAsMap().get("resourcesWithDefaultOwner").toString(), containsString(workspaceId));
            assertThat(sharingRecord(client, workspaceId).at("/created_by/user").asString(), equalTo("some_user"));
            assertThat(sharingRecord(client, workspaceId).get("share_with"), nullValue());
        }
    }

    @Test
    public void testMigrateInheritFromRejectsATypeThatDeclaresAParent() {
        String groupId = createSampleResourceGroup();
        createSampleResourceWithGroup(groupId, false);
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse response = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_inheritFrom(""));
            response.assertStatusCode(HttpStatus.SC_BAD_REQUEST);
            assertThat(response.getBody(), containsString("which declares parent"));
        }
    }

    /** Writes a workspace that names {@code groupId}, as a plugin whose type declares no parent would, with no record. */
    private static String createWorkspaceInGroup(TestRestClient client, String groupId) {
        String workspaceId = "ws-" + java.util.UUID.randomUUID();
        client.putJson(
            RESOURCE_INDEX_NAME + "/_doc/" + workspaceId + "?refresh=true",
            "{\"resource_type\":\"" + WORKSPACE_TYPE + "\",\"name\":\"ws\",\"group_id\":\"" + groupId + "\"}"
        ).assertStatusCode(HttpStatus.SC_CREATED);
        // A direct write may or may not get a record from the index listener; migrate must find none
        client.delete(RESOURCE_SHARING_INDEX + "/_doc/" + workspaceId + "?refresh=true");
        // The write can create the sharing index, and migrate reads it strictly, so wait until its shard is started
        client.get("_cluster/health/" + RESOURCE_SHARING_INDEX + "?wait_for_status=yellow&timeout=30s").assertStatusCode(HttpStatus.SC_OK);
        return workspaceId;
    }

    /** The valid payload with an {@code inherit_from} on the sample group, plus {@code extraInheritFields}. */
    private static String migrationPayload_inheritFrom(String extraInheritFields) {
        return """
            {
              "source_index": "%s",
              "username_path": "user/name",
              "backend_roles_path": "user/backend_roles",
              "default_owner": "some_user",
              "default_access_level": {
                "sample-resource": "sample_read_only",
                "sample-resource-group": "sample_group_read_only",
                "workspace": "workspace_read_only"
              },
              "inherit_from": {"resource_type": "%s", "id_path": "group_id"%s}
            }
            """.formatted(RESOURCE_INDEX_NAME, RESOURCE_GROUP_TYPE, extraInheritFields);
    }

    /** Replaces the {@code share_with} of a sharing record. */
    private static void setRecordSharing(TestRestClient client, String resourceId, String shareWithJson) {
        ObjectNode record = (ObjectNode) sharingRecord(client, resourceId);
        record.set("share_with", tools.jackson.databind.json.JsonMapper.builder().build().readTree(shareWithJson));
        client.putJson(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId + "?refresh=true", record.toString())
            .assertStatusCode(HttpStatus.SC_OK);
    }

    private static JsonNode sharingRecord(TestRestClient client, String resourceId) {
        TestRestClient.HttpResponse response = client.get(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId);
        response.assertStatusCode(HttpStatus.SC_OK);
        return response.bodyAsJsonNode().get("_source");
    }

    private static void deleteSharingRecord(TestRestClient client, String resourceId) {
        client.delete(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId + "?refresh=true").assertStatusCode(HttpStatus.SC_OK);
    }

    /** Rewrites the owner and tenant of a sharing record, as if another user in another tenant had created it. */
    private static void setRecordOwner(TestRestClient client, String resourceId, String owner, String tenant) {
        ObjectNode record = (ObjectNode) sharingRecord(client, resourceId);
        ((ObjectNode) record.get("created_by")).put("user", owner);
        record.put("tenant", tenant);
        client.putJson(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId + "?refresh=true", record.toString())
            .assertStatusCode(HttpStatus.SC_OK);
    }

    @Test
    public void testMigrateMigratesOnlyTheDocumentsThatMatchTheQuery() {
        String included = createSampleResource();
        String excluded = createSampleResource();
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"ids\": {\"values\": [\"" + included + "\"]}}")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 1; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );
            client.get(RESOURCE_SHARING_INDEX + "/_doc/" + included).assertStatusCode(HttpStatus.SC_OK);
            client.get(RESOURCE_SHARING_INDEX + "/_doc/" + excluded).assertStatusCode(HttpStatus.SC_NOT_FOUND);
        }
    }

    @Test
    public void testMigrateRejectsAQueryThatDoesNotParse() {
        createSampleResource();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"no_such_query\": {}}")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_BAD_REQUEST);
            assertThat(migrateResponse.getBody(), containsString("query must contain exactly one valid query DSL object"));
        }
    }

    @Test
    public void testMigrateGivesGeneralAccessToTheDocumentsThatMatchTheQuery() {
        String publicResource = createSampleResource();
        String privateResource = createSampleResource();
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse first = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"ids\": {\"values\": [\"" + publicResource + "\"]}}", "sample_read_only")
            );
            first.assertStatusCode(HttpStatus.SC_OK);
            TestRestClient.HttpResponse rest = client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
            rest.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                rest.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 1; backfilledExisting 0; skippedNoType 0; skippedExisting 1; failed 0")
            );

            assertThat(sharingRecord(client, publicResource).at("/share_with/general_access").asString(), equalTo("sample_read_only"));
            assertThat(sharingRecord(client, privateResource).at("/share_with/general_access").isMissingNode(), equalTo(true));
            // The search filter matches general access through this field
            TestRestClient.HttpResponse doc = client.get(RESOURCE_INDEX_NAME + "/_doc/" + publicResource);
            assertThat(doc.bodyAsJsonNode().at("/_source/all_shared_principals").toString(), containsString("public"));
        }
    }

    @Test
    public void testMigrateReportsGeneralAccessThatAnExistingRecordDoesNotGet() {
        String resourceId = createSampleResource();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            // The record was created when the resource was written, so the migration leaves it as it is
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"match_all\": {}}", "sample_read_only")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(migrateResponse.bodyAsMap().get("existingWithoutGeneralAccess"), equalTo(List.of(resourceId)));
            assertThat(sharingRecord(client, resourceId).at("/share_with/general_access").isMissingNode(), equalTo(true));
        }
    }

    @Test
    public void testMigrateRejectsAQueryTypeThatIsNotAccepted() {
        createSampleResource();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery(
                    "{\"terms\": {\"name\": {\"index\": \".opendistro_security\", \"id\": \"config\", \"path\": \"x\"}}}"
                )
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_BAD_REQUEST);
            assertThat(migrateResponse.getBody(), containsString("is not accepted"));
        }
    }

    @Test
    public void testMigrateGeneralAccessLetsAnotherUserReadTheResource() {
        String publicResource = createSampleResourceNoUser();
        String privateResource = createSampleResourceNoUser();
        clearResourceSharingEntries();

        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"ids\": {\"values\": [\"" + publicResource + "\"]}}", "sample_read_only")
            ).assertStatusCode(HttpStatus.SC_OK);
            client.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid()).assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                sharingRecord(client, publicResource).get("share_with").toString(),
                equalTo("{\"general_access\":\"sample_read_only\"}")
            );
        }
        try (TestRestClient user = cluster.getRestClient(LIMITED_ACCESS_USER)) {
            user.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + publicResource).assertStatusCode(HttpStatus.SC_OK);
            assertThat(user.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + privateResource).getStatusCode(), equalTo(HttpStatus.SC_FORBIDDEN));
        }
    }

    @Test
    public void testMigrateRejectsAGeneralAccessLevelThatCanShare() {
        createSampleResource();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"match_all\": {}}", "sample_full_access")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_BAD_REQUEST);
            assertThat(migrateResponse.getBody(), containsString("includes share permission"));
        }
    }

    @Test
    public void testMigrateQueryCanUseAFieldNamedLikeARequestField() {
        createSampleResource();
        clearResourceSharingEntries();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"bool\": {\"must_not\": {\"term\": {\"query\": \"x\"}}}}")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_OK);
            assertThat(
                migrateResponse.bodyAsMap().get("summary"),
                equalTo("Migration complete. migrated 1; backfilledExisting 0; skippedNoType 0; skippedExisting 0; failed 0")
            );
        }
    }

    @Test
    public void testMigrateRejectsAGeneralAccessLevelTheTypeDoesNotHave() {
        createSampleResource();
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            TestRestClient.HttpResponse migrateResponse = client.postJson(
                RESOURCE_SHARING_MIGRATION_ENDPOINT,
                migrationPayload_withQuery("{\"match_all\": {}}", "no_such_level")
            );
            migrateResponse.assertStatusCode(HttpStatus.SC_BAD_REQUEST);
            assertThat(migrateResponse.getBody(), containsString("Invalid access level no_such_level"));
        }
    }

    private String createSampleResourceGroup() {
        try (TestRestClient client = cluster.getRestClient(MIGRATION_USER)) {
            String sampleGroup = """
                {
                    "name":"sample_group"
                }
                """;
            TestRestClient.HttpResponse response = client.putJson(SAMPLE_RESOURCE_GROUP_CREATE_ENDPOINT, sampleGroup);
            response.assertStatusCode(HttpStatus.SC_OK);
            String groupId = response.getTextFromJsonBody("/message").split(":")[1].trim();
            Awaitility.await()
                .alias("Wait until group is populated")
                .until(() -> client.get(SAMPLE_RESOURCE_GROUP_GET_ENDPOINT + "/" + groupId).getStatusCode(), equalTo(200));
            return groupId;
        }
    }

    private String createSampleResourceWithGroup(String groupId) {
        return createSampleResourceWithGroup(groupId, true);
    }

    private String createSampleResourceWithGroup(String groupId, boolean storeUser) {
        try (TestRestClient client = cluster.getRestClient(MIGRATION_USER)) {
            String sampleResource = """
                {
                    "name":"sample_with_group",
                    "group_id":"%s",
                    "store_user": %s
                }
                """.formatted(groupId, storeUser);
            TestRestClient.HttpResponse response = client.putJson(SAMPLE_RESOURCE_CREATE_ENDPOINT, sampleResource);
            response.assertStatusCode(HttpStatus.SC_OK);
            String resourceId = response.getTextFromJsonBody("/message").split(":")[1].trim();
            Awaitility.await()
                .alias("Wait until resource is populated")
                .until(() -> client.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + resourceId).getStatusCode(), equalTo(200));
            return resourceId;
        }
    }

    /**
     * A type migrated before it is protected has records when protection starts, so its owner never gets a 403. A
     * second run after protection picks up the resources written in between.
     */
    @Test
    public void testMigrateBeforeProtectingLeavesNoResourceWithoutARecord() {
        try (TestRestClient admin = cluster.getRestClient(cluster.getAdminCertificate())) {
            setProtectedTypes(admin, List.of());
            try {
                String first = createSampleResource();
                admin.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid()).assertStatusCode(HttpStatus.SC_OK);
                admin.get(RESOURCE_SHARING_INDEX + "/_doc/" + first).assertStatusCode(HttpStatus.SC_OK);
                String second = createSampleResource();

                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
                try (TestRestClient owner = cluster.getRestClient(MIGRATION_USER)) {
                    owner.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + first).assertStatusCode(HttpStatus.SC_OK);
                }

                TestRestClient.HttpResponse rerun = admin.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
                rerun.assertStatusCode(HttpStatus.SC_OK);
                assertThat(rerun.bodyAsMap().get("summary").toString(), containsString("migrated 1;"));
                admin.get(RESOURCE_SHARING_INDEX + "/_doc/" + second).assertStatusCode(HttpStatus.SC_OK);

                // The index was created while the type was not protected, and the index listener still writes records
                String third = createSampleResource();
                Awaitility.await().until(() -> admin.get(RESOURCE_SHARING_INDEX + "/_doc/" + third).getStatusCode(), equalTo(200));
            } finally {
                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
            }
        }
    }

    /**
     * The run after protection replaces each record that an earlier run wrote while the type was not protected, so a
     * change to the resource in between is in the record, and it deletes the record of a resource deleted in between.
     */
    @Test
    public void testMigrateAfterProtectingReplacesAndRemovesTheRecordsOfTheFirstRun() {
        try (TestRestClient admin = cluster.getRestClient(cluster.getAdminCertificate())) {
            setProtectedTypes(admin, List.of());
            try {
                String kept = createSampleResource();
                String deleted = createSampleResource();
                String changed = createSampleResource();
                TestRestClient.HttpResponse first = admin.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
                first.assertStatusCode(HttpStatus.SC_OK);
                assertThat(first.bodyAsMap().get("unprotectedTypes"), equalTo(List.of(RESOURCE_TYPE)));

                admin.delete(RESOURCE_INDEX_NAME + "/_doc/" + deleted + "?refresh=true").assertStatusCode(HttpStatus.SC_OK);
                admin.postJson(
                    RESOURCE_INDEX_NAME + "/_update/" + changed + "?refresh=true",
                    "{\"doc\":{\"user\":{\"name\":\"" + MIGRATION_USER.getName() + "\",\"backend_roles\":[\"new_role\"]}}}"
                ).assertStatusCode(HttpStatus.SC_OK);

                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
                TestRestClient.HttpResponse rerun = admin.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
                rerun.assertStatusCode(HttpStatus.SC_OK);

                assertThat(rerun.bodyAsMap().get("removedRecords"), equalTo(List.of(deleted)));
                assertThat(rerun.bodyAsMap().get("refreshedRecords").toString(), containsString(kept));
                assertThat(rerun.bodyAsMap().get("refreshedRecords").toString(), containsString(changed));
                assertThat(rerun.bodyAsMap().get("unprotectedTypes"), equalTo(List.of()));
                admin.get(RESOURCE_SHARING_INDEX + "/_doc/" + deleted).assertStatusCode(HttpStatus.SC_NOT_FOUND);
                assertThat(
                    admin.get(RESOURCE_SHARING_INDEX + "/_doc/" + changed)
                        .getTextFromJsonBody("/_source/share_with/sample_read_only/backend_roles/0"),
                    equalTo("new_role")
                );
            } finally {
                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
            }
        }
    }

    /** A record that an earlier run marked is replaced, so a general_access requested after protection applies to it. */
    @Test
    public void testMigrateAfterProtectingGivesGeneralAccessToAMarkedRecord() {
        try (TestRestClient admin = cluster.getRestClient(cluster.getAdminCertificate())) {
            setProtectedTypes(admin, List.of());
            try {
                String resourceId = createSampleResource();
                String onlyThisResource = "{\"ids\": {\"values\": [\"" + resourceId + "\"]}}";
                admin.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_withQuery(onlyThisResource))
                    .assertStatusCode(HttpStatus.SC_OK);
                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));

                TestRestClient.HttpResponse rerun = admin.postJson(
                    RESOURCE_SHARING_MIGRATION_ENDPOINT,
                    migrationPayload_withQuery(onlyThisResource, "sample_read_only")
                );
                rerun.assertStatusCode(HttpStatus.SC_OK);
                assertThat(rerun.bodyAsMap().get("refreshedRecords"), equalTo(List.of(resourceId)));
                assertThat(rerun.bodyAsMap().get("existingWithoutGeneralAccess"), equalTo(List.of()));
                assertThat(sharingRecord(admin, resourceId).at("/share_with/general_access").asString(), equalTo("sample_read_only"));
            } finally {
                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
            }
        }
    }

    /** A share made after protection rewrites the record without its mark, so the next run keeps the share. */
    @Test
    public void testMigrateAfterProtectingKeepsAShareMadeThroughTheShareApi() {
        try (TestRestClient admin = cluster.getRestClient(cluster.getAdminCertificate())) {
            setProtectedTypes(admin, List.of());
            try {
                String resourceId = createSampleResource();
                admin.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid()).assertStatusCode(HttpStatus.SC_OK);
                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
                try (TestRestClient owner = cluster.getRestClient(MIGRATION_USER)) {
                    owner.putJson(
                        SECURITY_SHARE_ENDPOINT,
                        putSharingInfoPayload(resourceId, RESOURCE_TYPE, "sample_read_only", Recipient.USERS, "reader")
                    ).assertStatusCode(HttpStatus.SC_OK);
                }

                TestRestClient.HttpResponse rerun = admin.postJson(RESOURCE_SHARING_MIGRATION_ENDPOINT, migrationPayload_valid());
                rerun.assertStatusCode(HttpStatus.SC_OK);
                assertThat(rerun.bodyAsMap().get("refreshedRecords"), equalTo(List.of()));
                assertThat(
                    admin.get(RESOURCE_SHARING_INDEX + "/_doc/" + resourceId)
                        .getTextFromJsonBody("/_source/share_with/sample_read_only/users/0"),
                    equalTo("reader")
                );
            } finally {
                setProtectedTypes(admin, List.of(RESOURCE_TYPE, RESOURCE_GROUP_TYPE, WORKSPACE_TYPE));
            }
        }
    }

    private static void setProtectedTypes(TestRestClient admin, List<String> types) {
        String list = types.stream().map(type -> "\"" + type + "\"").collect(java.util.stream.Collectors.joining(","));
        admin.putJson("_cluster/settings", "{\"transient\":{\"" + OPENSEARCH_RESOURCE_SHARING_PROTECTED_TYPES + "\":[" + list + "]}}")
            .assertStatusCode(HttpStatus.SC_OK);
    }

    private String createSampleResource() {
        try (TestRestClient client = cluster.getRestClient(MIGRATION_USER)) {
            String sampleResource = """
                {
                    "name":"sample",
                    "store_user": true
                }
                """;

            TestRestClient.HttpResponse response = client.putJson(SAMPLE_RESOURCE_CREATE_ENDPOINT, sampleResource);

            String resourceId = response.getTextFromJsonBody("/message").split(":")[1].trim();

            Awaitility.await()
                .alias("Wait until resource data is populated")
                .until(() -> client.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + resourceId).getStatusCode(), equalTo(200));
            return resourceId;
        }
    }

    private String createSampleResourceWithWorkspaces(String... workspaceIds) {
        try (TestRestClient client = cluster.getRestClient(MIGRATION_USER)) {
            StringBuilder wsArray = new StringBuilder("[");
            for (int i = 0; i < workspaceIds.length; i++) {
                if (i > 0) wsArray.append(",");
                wsArray.append("\"").append(workspaceIds[i]).append("\"");
            }
            wsArray.append("]");
            String sampleResource = ("{\"name\":\"sample_ws\",\"store_user\":true,\"workspaces\":" + wsArray + "}");

            TestRestClient.HttpResponse response = client.putJson(SAMPLE_RESOURCE_CREATE_ENDPOINT, sampleResource);
            response.assertStatusCode(HttpStatus.SC_OK);
            String resourceId = response.getTextFromJsonBody("/message").split(":")[1].trim();
            Awaitility.await()
                .alias("Wait until resource with workspaces is populated")
                .until(() -> client.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + resourceId).getStatusCode(), equalTo(200));
            return resourceId;
        }
    }

    private String createSampleResourceNoUser() {
        try (TestRestClient client = cluster.getRestClient(MIGRATION_USER)) {
            String sampleResource = """
                {
                    "name":"sample2"
                }
                """;

            TestRestClient.HttpResponse response = client.putJson(SAMPLE_RESOURCE_CREATE_ENDPOINT, sampleResource);

            String resourceId = response.getTextFromJsonBody("/message").split(":")[1].trim();

            Awaitility.await()
                .alias("Wait until resource data is populated")
                .until(() -> client.get(SAMPLE_RESOURCE_GET_ENDPOINT + "/" + resourceId).getStatusCode(), equalTo(200));
            return resourceId;
        }
    }

    // Since the plugins is labelled as resource-sharing-plugin and we create resource post labelling it as such,
    // corresponding sharing entries are automatically created in the sharing index.
    // To mimic the actual migration behavior, we clear out any existing entries to allow the migrate API to work as expected
    private void clearResourceSharingEntries() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {

            String deleteBody = """
                {
                  "query": {
                    "match_all": {}
                  }
                }
                """;
            // conflicts=proceed: an async workspace-reconcile write may touch a record mid-delete; skip the conflict
            // rather than fail (the whole index is dropped next anyway).
            TestRestClient.HttpResponse response = client.postJson(
                RESOURCE_SHARING_INDEX + "/_delete_by_query?refresh=true&conflicts=proceed",
                deleteBody
            );

            response.assertStatusCode(HttpStatus.SC_OK);

            client.delete(RESOURCE_SHARING_INDEX + "/?ignore_unavailable=true");
        }
    }

    // The workspace-reconcile listener may asynchronously stamp `workspaces` (empty for non-workspace resources) and
    // the monotonic-guard `workspaces_seq_no` onto sharing records. These are reconciliation metadata, not sharing
    // content, so strip them before comparing records by value against expectedHits().
    private static ObjectNode stripReconcileFields(ObjectNode hit) {
        JsonNode src = hit.get("_source");
        if (src instanceof ObjectNode source) {
            source.remove("workspaces");
            source.remove("workspaces_seq_no");
        }
        return hit;
    }

    private List<ObjectNode> expectedHits(String resourceId, String resourceIdNoUser, String accessLevel) {

        ObjectMapper mapper = new ObjectMapper();

        ObjectNode hitWithDefaultUser = mapper.createObjectNode();
        ObjectNode hitWithMigratedUser = mapper.createObjectNode();

        populateNode(hitWithMigratedUser, resourceId, MIGRATION_USER.getName(), accessLevel);
        populateNode(hitWithDefaultUser, resourceIdNoUser, "some_user", accessLevel);

        return List.of(hitWithDefaultUser, hitWithMigratedUser);
    }

    private void populateNode(ObjectNode hit, String resourceId, String username, String accessLevel) {
        // 2) Create the hit object
        hit.put("_index", RESOURCE_SHARING_INDEX);
        hit.put("_id", resourceId);
        hit.put("_score", 1.0);

        // 3) Build the _source sub-object
        ObjectNode source = hit.putObject("_source");
        source.put("resource_id", resourceId);
        source.put("resource_type", RESOURCE_TYPE);

        ObjectNode createdBy = source.putObject("created_by");
        createdBy.put("user", username);

        if (username.equals(MIGRATION_USER.getName())) {
            ObjectNode shareWith = source.putObject("share_with");
            ObjectNode readOnly = shareWith.putObject(accessLevel);
            ArrayNode backendRoles = readOnly.putArray("backend_roles");
            backendRoles.add("admin");
        }
    }
}
