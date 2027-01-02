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

package org.opensearch.security.privileges.int_tests;

import java.util.List;
import java.util.Map;

import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;
import org.opensearch.test.framework.data.TestComponentTemplate;
import org.opensearch.test.framework.data.TestIndexTemplate;
import org.opensearch.test.framework.log.LogCapturingAppender;
import org.opensearch.test.framework.log.LogsRule;
import org.opensearch.transport.client.Client;

import tools.jackson.databind.JsonNode;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.opensearch.action.admin.indices.alias.IndicesAliasesRequest.AliasActions.Type.ADD;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.matcher.RestMatchers.isCreated;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * Tests index permissions with {@code restrict_to_alias}. Such a permission covers a request that names the alias or
 * data stream, but not a request that names one of its member indices.
 * <p>
 * For the actions of such a permission, its member indices and other aliases and data streams over them are also not
 * available through other permissions of the user.
 * <p>
 * The v4 privileges evaluator checks the names in the request. The legacy privileges evaluator checks the member
 * indices of a requested alias, so with it such a permission does not grant access through the alias.
 */
@RunWith(Parameterized.class)
public class RestrictToAliasIntTests {

    static final String INDEX = "patients";
    static final String ALIAS = "cardiology_view";
    static final String OTHER_INDEX = "other_index";
    static final String OTHER_ALIAS = "other_alias";
    static final String UNFILTERED_ALIAS = "all_patients";
    static final String FILTERED_ALIAS = "oncology_view";
    static final String DATA_STREAM = "logs-app";
    static final String DATA_STREAM_BACKING_INDEX = ".ds-logs-app-000001";
    static final int ALIAS_DOCS = 5;
    static final int INDEX_DOCS = 12;
    static final String ALIAS_DOC_ID = "c1";

    static final String ONCOLOGY_DLS = "{\"term\":{\"dept\":\"oncology\"}}";
    static final String MATCH_ALL_DLS = "{\"bool\":{\"must_not\":{\"term\":{\"dept\":\"none\"}}}}";

    static final Role VIEW_ROLE = readRole("view_role").indexPermissions("read").restrictToAlias(true).on(ALIAS);
    static final Role ALIAS_ROLE = readRole("alias_role").indexPermissions("read").on(ALIAS);
    static final Role INDEX_ROLE = readRole("index_role").indexPermissions("read").on(INDEX);
    static final Role INDEX_WITH_DLS_ROLE = readRole("index_with_dls_role").indexPermissions("read").dls(ONCOLOGY_DLS).on(INDEX);
    static final Role VIEW_WITH_DLS_ROLE = readRole("view_with_dls_role").indexPermissions("read")
        .dls(MATCH_ALL_DLS)
        .restrictToAlias(true)
        .on(ALIAS);
    static final Role UNFILTERED_ALIAS_WITH_DLS_ROLE = readRole("unfiltered_alias_with_dls_role").indexPermissions("read")
        .dls(ONCOLOGY_DLS)
        .on(UNFILTERED_ALIAS);
    static final Role DATA_STREAM_VIEW_ROLE = readRole("data_stream_view_role").indexPermissions("read")
        .restrictToAlias(true)
        .on(DATA_STREAM);

    static final TestSecurityConfig.User VIEW_USER = new TestSecurityConfig.User("view_user").roles(VIEW_ROLE);
    static final TestSecurityConfig.User ALIAS_USER = new TestSecurityConfig.User("alias_user").roles(ALIAS_ROLE);
    static final TestSecurityConfig.User FLS_VIEW_USER = new TestSecurityConfig.User("fls_view_user").roles(
        readRole("fls_view_role").indexPermissions("read").fls("dept").restrictToAlias(true).on("cardiology_*")
    );
    static final TestSecurityConfig.User VIEW_AND_ALIAS_USER = new TestSecurityConfig.User("view_and_alias_user").roles(
        VIEW_ROLE,
        ALIAS_ROLE
    );
    static final TestSecurityConfig.User VIEW_AND_INDEX_USER = new TestSecurityConfig.User("view_and_index_user").roles(
        VIEW_ROLE,
        INDEX_ROLE
    );
    static final TestSecurityConfig.User VIEW_AND_INDEX_WITH_DLS_USER = new TestSecurityConfig.User("view_and_index_with_dls_user").roles(
        VIEW_ROLE,
        INDEX_WITH_DLS_ROLE
    );
    static final TestSecurityConfig.User VIEW_WITH_DLS_AND_INDEX_WITH_DLS_USER = new TestSecurityConfig.User(
        "view_with_dls_and_index_with_dls_user"
    ).roles(VIEW_WITH_DLS_ROLE, INDEX_WITH_DLS_ROLE);
    static final TestSecurityConfig.User VIEW_AND_INDEX_SAME_ROLE_USER = new TestSecurityConfig.User("view_and_index_same_role_user").roles(
        readRole("view_and_index_role").indexPermissions("read").restrictToAlias(true).on(ALIAS).indexPermissions("read").on(INDEX)
    );
    static final TestSecurityConfig.User VIEW_AND_OTHER_INDEX_USER = new TestSecurityConfig.User("view_and_other_index_user").roles(
        readRole("view_and_other_index_role").indexPermissions("read")
            .restrictToAlias(true)
            .on(ALIAS)
            .indexPermissions("read")
            .on(OTHER_INDEX)
    );
    static final TestSecurityConfig.User DATA_STREAM_VIEW_USER = new TestSecurityConfig.User("data_stream_view_user").roles(
        DATA_STREAM_VIEW_ROLE
    );
    static final TestSecurityConfig.User DATA_STREAM_USER = new TestSecurityConfig.User("data_stream_user").roles(
        readRole("data_stream_role").indexPermissions("read").on(DATA_STREAM)
    );
    static final TestSecurityConfig.User VIEW_AND_UNFILTERED_ALIAS_USER = new TestSecurityConfig.User("view_and_unfiltered_alias_user")
        .roles(VIEW_ROLE, readRole("unfiltered_alias_role").indexPermissions("read").on(UNFILTERED_ALIAS));
    static final TestSecurityConfig.User VIEW_AND_UNFILTERED_ALIAS_WITH_DLS_USER = new TestSecurityConfig.User(
        "view_and_unfiltered_alias_with_dls_user"
    ).roles(VIEW_ROLE, UNFILTERED_ALIAS_WITH_DLS_ROLE);
    static final TestSecurityConfig.User VIEW_WITH_DLS_AND_UNFILTERED_ALIAS_WITH_DLS_USER = new TestSecurityConfig.User(
        "view_with_dls_and_unfiltered_alias_with_dls_user"
    ).roles(VIEW_WITH_DLS_ROLE, UNFILTERED_ALIAS_WITH_DLS_ROLE);
    static final TestSecurityConfig.User VIEW_AND_FILTERED_ALIAS_USER = new TestSecurityConfig.User("view_and_filtered_alias_user").roles(
        VIEW_ROLE,
        readRole("filtered_alias_role").indexPermissions("read").on(FILTERED_ALIAS)
    );
    static final TestSecurityConfig.User VIEW_AND_UNFILTERED_ALIAS_SAME_ROLE_USER = new TestSecurityConfig.User(
        "view_and_unfiltered_alias_same_role_user"
    ).roles(
        readRole("view_and_unfiltered_alias_role").indexPermissions("read")
            .restrictToAlias(true)
            .on(ALIAS)
            .indexPermissions("read")
            .on(UNFILTERED_ALIAS)
    );
    static final TestSecurityConfig.User VIEW_AND_OTHER_ALIAS_USER = new TestSecurityConfig.User("view_and_other_alias_user").roles(
        VIEW_ROLE,
        readRole("other_alias_role").indexPermissions("read").on(OTHER_ALIAS)
    );
    static final TestSecurityConfig.User DATA_STREAM_VIEW_AND_BACKING_INDEX_USER = new TestSecurityConfig.User(
        "data_stream_view_and_backing_index_user"
    ).roles(DATA_STREAM_VIEW_ROLE, readRole("backing_index_role").indexPermissions("read").on(".ds-logs-*"));

    static Role readRole(String name) {
        return new Role(name).clusterPermissions("cluster_composite_ops_ro");
    }

    static LocalCluster.Builder clusterBuilder() {
        return new LocalCluster.Builder().singleNode()
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(
                VIEW_USER,
                ALIAS_USER,
                FLS_VIEW_USER,
                VIEW_AND_ALIAS_USER,
                VIEW_AND_INDEX_USER,
                VIEW_AND_OTHER_INDEX_USER,
                VIEW_AND_INDEX_WITH_DLS_USER,
                VIEW_WITH_DLS_AND_INDEX_WITH_DLS_USER,
                VIEW_AND_INDEX_SAME_ROLE_USER,
                DATA_STREAM_VIEW_AND_BACKING_INDEX_USER,
                VIEW_AND_UNFILTERED_ALIAS_USER,
                VIEW_AND_UNFILTERED_ALIAS_WITH_DLS_USER,
                VIEW_WITH_DLS_AND_UNFILTERED_ALIAS_WITH_DLS_USER,
                VIEW_AND_FILTERED_ALIAS_USER,
                VIEW_AND_UNFILTERED_ALIAS_SAME_ROLE_USER,
                VIEW_AND_OTHER_ALIAS_USER,
                DATA_STREAM_VIEW_USER,
                DATA_STREAM_USER
            )
            .indexTemplates(
                new TestIndexTemplate("logs_template", "logs-*").dataStream().composedOf(TestComponentTemplate.DATA_STREAM_MINIMAL)
            );
    }

    static void createTestData(LocalCluster cluster) {
        try (Client client = cluster.getInternalNodeClient()) {
            for (int i = 1; i <= INDEX_DOCS; i++) {
                String dept = i <= ALIAS_DOCS ? "cardiology" : "oncology";
                String id = (i <= ALIAS_DOCS ? "c" : "o") + i;
                client.prepareIndex(INDEX).setId(id).setRefreshPolicy(IMMEDIATE).setSource("dept", dept, "note", "note " + i).get();
            }
            client.prepareIndex(OTHER_INDEX).setRefreshPolicy(IMMEDIATE).setSource("dept", "other").get();
            client.admin()
                .indices()
                .aliases(
                    new IndicesAliasesRequest().addAliasAction(
                        new IndicesAliasesRequest.AliasActions(ADD).index(INDEX)
                            .alias(ALIAS)
                            .filter(QueryBuilders.termQuery("dept", "cardiology"))
                    )
                        .addAliasAction(new IndicesAliasesRequest.AliasActions(ADD).index(INDEX).alias(UNFILTERED_ALIAS))
                        .addAliasAction(
                            new IndicesAliasesRequest.AliasActions(ADD).index(INDEX)
                                .alias(FILTERED_ALIAS)
                                .filter(QueryBuilders.termQuery("dept", "oncology"))
                        )
                        .addAliasAction(new IndicesAliasesRequest.AliasActions(ADD).index(OTHER_INDEX).alias(OTHER_ALIAS))
                )
                .actionGet();
            for (int i = 0; i < 3; i++) {
                client.prepareIndex(DATA_STREAM)
                    .setOpType(DocWriteRequest.OpType.CREATE)
                    .setRefreshPolicy(IMMEDIATE)
                    .setSource("@timestamp", "2026-01-0" + (i + 1) + "T00:00:00Z", "message", "m" + i)
                    .get();
            }
        }
    }

    @ClassRule
    public static final ClusterConfig.ClusterInstances clusterInstances = new ClusterConfig.ClusterInstances(
        RestrictToAliasIntTests::clusterBuilder,
        RestrictToAliasIntTests::createTestData
    );

    @ClassRule
    public static final ClusterConfig.ClusterInstances dfmEmptyOverridesAllClusterInstances = new ClusterConfig.ClusterInstances(
        () -> clusterBuilder().nodeSettings(Map.of(ConfigConstants.SECURITY_DFM_EMPTY_OVERRIDES_ALL, true)),
        RestrictToAliasIntTests::createTestData
    );

    final ClusterConfig clusterConfig;
    final LocalCluster cluster;

    @Parameters(name = "{0}, dfm_empty_overrides_all={1}")
    public static List<Object[]> params() {
        return List.of(
            new Object[] { ClusterConfig.LEGACY_PRIVILEGES_EVALUATION, false },
            new Object[] { ClusterConfig.LEGACY_PRIVILEGES_EVALUATION, true },
            new Object[] { ClusterConfig.V4_PRIVILEGES_EVALUATION, false },
            new Object[] { ClusterConfig.V4_PRIVILEGES_EVALUATION, true }
        );
    }

    public RestrictToAliasIntTests(ClusterConfig clusterConfig, boolean dfmEmptyOverridesAll) {
        this.clusterConfig = clusterConfig;
        this.cluster = (dfmEmptyOverridesAll ? dfmEmptyOverridesAllClusterInstances : clusterInstances).get(clusterConfig);
    }

    @Rule
    public LogsRule logsRule = new LogsRule("org.opensearch.security.privileges.PrivilegesConfiguration");

    @Test
    public void warningForLegacyPrivilegesEvaluation() {
        String role = "restrict_to_alias_warning_" + clusterConfig.name;
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            String body = "{\"index_permissions\":[{\"index_patterns\":[\""
                + ALIAS
                + "\"],\"allowed_actions\":[\"read\"],"
                + "\"restrict_to_alias\":true}]}";
            assertThat(client.putJson("_plugins/_security/api/roles/" + role, body), isCreated());
            try {
                boolean warned = LogCapturingAppender.getLogMessagesAsString()
                    .stream()
                    .anyMatch(message -> message.contains("use restrict_to_alias") && message.contains(role));
                assertThat(warned, is(clusterConfig.legacyPrivilegeEvaluation));
            } finally {
                client.delete("_plugins/_security/api/roles/" + role);
            }
        }
    }

    @Test
    public void search_alias() {
        HttpResponse response = search(VIEW_USER, ALIAS);
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(response, isForbidden());
        } else {
            assertHits(response, ALIAS_DOCS);
        }
    }

    @Test
    public void search_wildcardThatMatchesAlias() {
        // The wildcard is expanded to the member indices of the alias, so the request does not name the alias
        HttpResponse response = search(VIEW_USER, "cardiology_*");
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(response, isForbidden());
        } else {
            assertHits(response, 0);
        }
    }

    @Test
    public void search_index() {
        assertThat(get(VIEW_USER, INDEX + "/_search"), isForbidden());
    }

    @Test
    public void count_index() {
        assertThat(get(VIEW_USER, INDEX + "/_count"), isForbidden());
    }

    @Test
    public void count_alias() {
        HttpResponse response = get(VIEW_USER, ALIAS + "/_count");
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(response, isForbidden());
        } else {
            assertThat(response, isOk());
            assertThat(response.getIntFromJsonBody("/count"), equalTo(ALIAS_DOCS));
        }
    }

    @Test
    public void getDocument_index() {
        assertThat(get(VIEW_USER, INDEX + "/_doc/" + ALIAS_DOC_ID), isForbidden());
    }

    @Test
    public void multiGet_index() {
        assertMultiGetDenied(post(VIEW_USER, "_mget", mgetBody(INDEX)));
    }

    @Test
    public void multiSearch_index() {
        HttpResponse response = post(VIEW_USER, "_msearch", "{\"index\":\"" + INDEX + "\"}\n{\"query\":{\"match_all\":{}}}\n");
        assertThat(response, isOk());
        assertThat(response.getBody(), response.bodyAsJsonNode().at("/responses/0/status").asInt(), equalTo(403));
    }

    @Test
    public void multiSearch_alias() {
        HttpResponse response = post(VIEW_USER, "_msearch", "{\"index\":\"" + ALIAS + "\"}\n{\"query\":{\"match_all\":{}}}\n");
        assertThat(response, isOk());
        JsonNode first = response.bodyAsJsonNode().at("/responses/0");
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(response.getBody(), first.at("/status").asInt(), equalTo(403));
        } else {
            assertThat(response.getBody(), first.at("/hits/total/value").asInt(), equalTo(ALIAS_DOCS));
        }
    }

    @Test
    public void explain_index() {
        HttpResponse response = post(VIEW_USER, INDEX + "/_explain/" + ALIAS_DOC_ID, "{\"query\":{\"match_all\":{}}}");
        assertThat(response, isForbidden());
    }

    @Test
    public void search_aliasAndIndex() {
        assertThat(get(VIEW_USER, ALIAS + "," + INDEX + "/_search"), isForbidden());
    }

    @Test
    public void fieldCaps_index() {
        assertThat(get(VIEW_USER, INDEX + "/_field_caps?fields=*"), isForbidden());
    }

    @Test
    public void fieldCaps_alias() {
        // Field capabilities resolves the alias to its member indices, so the request does not name the alias
        HttpResponse response = get(VIEW_USER, ALIAS + "/_field_caps?fields=*");
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(response, isForbidden());
        } else {
            assertThat(response, isOk());
            assertThat(response.getBody(), response.bodyAsJsonNode().at("/indices").isEmpty(), is(true));
        }
    }

    @Test
    public void search_withoutRestrictToAlias() {
        assertHits(search(ALIAS_USER, ALIAS), ALIAS_DOCS);
        assertHits(search(ALIAS_USER, INDEX), INDEX_DOCS);
    }

    @Test
    public void search_indexPatternWithFls() {
        HttpResponse aliasResponse = search(FLS_VIEW_USER, ALIAS);
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(aliasResponse, isForbidden());
        } else {
            assertHits(aliasResponse, ALIAS_DOCS);
            for (JsonNode hit : aliasResponse.bodyAsJsonNode().at("/hits/hits")) {
                assertThat(hit.at("/_source/dept").asText(), equalTo("cardiology"));
                assertThat(hit.at("/_source").has("note"), is(false));
            }
        }
        assertThat(get(FLS_VIEW_USER, INDEX + "/_search"), isForbidden());
    }

    @Test
    public void search_indexWithSecondRoleOnAlias() {
        assertThat(get(VIEW_AND_ALIAS_USER, INDEX + "/_search"), isForbidden());
    }

    @Test
    public void search_indexWithSecondRoleOnIndex() {
        assertThat(get(VIEW_AND_INDEX_USER, INDEX + "/_search"), isForbidden());
        assertThat(get(VIEW_AND_INDEX_USER, INDEX + "/_count"), isForbidden());
    }

    @Test
    public void search_indexWithSecondRoleOnIndexWithDls() {
        assertThat(get(VIEW_AND_INDEX_WITH_DLS_USER, INDEX + "/_search"), isForbidden());
        assertThat(get(VIEW_WITH_DLS_AND_INDEX_WITH_DLS_USER, INDEX + "/_search"), isForbidden());
    }

    @Test
    public void getDocument_indexWithSecondRoleOnIndex() {
        assertThat(get(VIEW_AND_INDEX_USER, INDEX + "/_doc/" + ALIAS_DOC_ID), isForbidden());
        assertMultiGetDenied(post(VIEW_AND_INDEX_USER, "_mget", mgetBody(INDEX)));
    }

    @Test
    public void search_unfilteredAliasOverSameIndex() {
        assertThat(get(VIEW_AND_UNFILTERED_ALIAS_USER, UNFILTERED_ALIAS + "/_search"), isForbidden());
        assertThat(get(VIEW_AND_UNFILTERED_ALIAS_USER, UNFILTERED_ALIAS + "/_count"), isForbidden());
    }

    @Test
    public void search_unfilteredAliasWithDlsOverSameIndex() {
        assertThat(get(VIEW_AND_UNFILTERED_ALIAS_WITH_DLS_USER, UNFILTERED_ALIAS + "/_search"), isForbidden());
        assertThat(get(VIEW_WITH_DLS_AND_UNFILTERED_ALIAS_WITH_DLS_USER, UNFILTERED_ALIAS + "/_search"), isForbidden());
    }

    @Test
    public void search_filteredAliasOverSameIndex() {
        assertThat(get(VIEW_AND_FILTERED_ALIAS_USER, FILTERED_ALIAS + "/_search"), isForbidden());
    }

    @Test
    public void search_aliasOverSameIndexWithSecondPermissionInSameRole() {
        assertThat(get(VIEW_AND_UNFILTERED_ALIAS_SAME_ROLE_USER, UNFILTERED_ALIAS + "/_search"), isForbidden());
        assertMultiGetDenied(post(VIEW_AND_UNFILTERED_ALIAS_SAME_ROLE_USER, "_mget", mgetBody(UNFILTERED_ALIAS)));
    }

    @Test
    public void search_aliasOverOtherIndex() {
        assertHits(search(VIEW_AND_OTHER_ALIAS_USER, OTHER_ALIAS), 1);
        HttpResponse response = search(VIEW_AND_OTHER_ALIAS_USER, ALIAS);
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(response, isForbidden());
        } else {
            assertHits(response, ALIAS_DOCS);
        }
    }

    @Test
    public void search_indexWithSecondPermissionInSameRole() {
        assertThat(get(VIEW_AND_INDEX_SAME_ROLE_USER, INDEX + "/_search"), isForbidden());
        assertThat(get(VIEW_AND_INDEX_SAME_ROLE_USER, INDEX + "/_doc/" + ALIAS_DOC_ID), isForbidden());
        assertMultiGetDenied(post(VIEW_AND_INDEX_SAME_ROLE_USER, "_mget", mgetBody(INDEX)));
    }

    @Test
    public void search_backingIndexWithSecondRoleOnBackingIndex() {
        assertHits(search(DATA_STREAM_VIEW_AND_BACKING_INDEX_USER, DATA_STREAM), 3);
        assertThat(get(DATA_STREAM_VIEW_AND_BACKING_INDEX_USER, DATA_STREAM_BACKING_INDEX + "/_search"), isForbidden());
    }

    @Test
    public void search_otherIndexPermissionInSameRole() {
        assertHits(search(VIEW_AND_OTHER_INDEX_USER, OTHER_INDEX), 1);
        assertThat(get(VIEW_AND_OTHER_INDEX_USER, INDEX + "/_search"), isForbidden());
        assertThat(get(VIEW_AND_OTHER_INDEX_USER, INDEX + "/_doc/" + ALIAS_DOC_ID), isForbidden());
    }

    @Test
    public void search_dataStream() {
        // Both privileges evaluators check a data stream by its name
        assertHits(search(DATA_STREAM_VIEW_USER, DATA_STREAM), 3);
        assertThat(get(DATA_STREAM_VIEW_USER, DATA_STREAM_BACKING_INDEX + "/_search"), isForbidden());
    }

    @Test
    public void search_dataStreamWithoutRestrictToAlias() {
        assertHits(search(DATA_STREAM_USER, DATA_STREAM), 3);
        assertHits(search(DATA_STREAM_USER, DATA_STREAM_BACKING_INDEX), 3);
    }

    private HttpResponse get(TestSecurityConfig.User user, String path) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            return client.get(path);
        }
    }

    private HttpResponse search(TestSecurityConfig.User user, String target) {
        return get(user, target + "/_search?size=50&track_total_hits=true");
    }

    private HttpResponse post(TestSecurityConfig.User user, String path, String body) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            return client.postJson(path, body);
        }
    }

    private static String mgetBody(String index) {
        return "{\"docs\":[{\"_index\":\"" + index + "\",\"_id\":\"" + ALIAS_DOC_ID + "\"}]}";
    }

    private static void assertMultiGetDenied(HttpResponse response) {
        if (response.getStatusCode() == 200) {
            assertThat(response.getBody(), response.getBooleanFromJsonBody("/docs/0/found"), is(false));
            assertThat(response.getBody(), response.bodyAsJsonNode().at("/docs/0/error/type").asText(), equalTo("security_exception"));
        } else {
            assertThat(response, isForbidden());
        }
    }

    private static void assertHits(HttpResponse response, int expected) {
        assertThat(response, isOk());
        assertThat(response.getBody(), response.getIntFromJsonBody("/hits/total/value"), equalTo(expected));
    }
}
