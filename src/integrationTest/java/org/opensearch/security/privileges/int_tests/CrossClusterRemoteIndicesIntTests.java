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

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.ClassRule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import org.opensearch.script.mustache.MustacheModulePlugin;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.certificate.TestCertificates;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.data.TestIndex;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.matcher.RestIndexMatchers.OnResponseIndexMatcher.containsExactly;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.junit.Assume.assumeTrue;

/**
 * Requests other than a search that name indices of other clusters ({@code remote:index}): a search template and a point
 * in time. Their requests return true from {@code IndicesRequest.supportsRemoteIndices()}, so this cluster checks only its
 * own indices, as for a search, and the remote cluster checks the others.
 */
@RunWith(Parameterized.class)
public class CrossClusterRemoteIndicesIntTests {

    static final TestIndex INDEX_A1 = TestIndex.name("index_a1").documentCount(1).seed(1).build();
    static final TestIndex INDEX_B1 = TestIndex.name("index_b1").documentCount(1).seed(2).build();
    static final TestIndex INDEX_R1 = TestIndex.name("index_r1").documentCount(1).seed(11).build();

    static final TestSecurityConfig.Role ROLE_A = new TestSecurityConfig.Role("remote_indices_role_a").clusterPermissions(
        "cluster_composite_ops_ro",
        "cluster_monitor"
    ).indexPermissions("read").on("index_a*");
    static final TestSecurityConfig.Role ROLE_A_REMOTE = new TestSecurityConfig.Role("remote_indices_role_a").clusterPermissions(
        "cluster_composite_ops_ro",
        "cluster_monitor"
    ).indexPermissions("read", "indices:admin/shards/search_shards").on("index_r*");
    static final TestSecurityConfig.User USER_A = new TestSecurityConfig.User("remote_indices_user_a").referencedRoles(ROLE_A);

    static final TestSecurityConfig.Role ROLE_R = new TestSecurityConfig.Role("remote_indices_role_r").clusterPermissions(
        "cluster_composite_ops_ro",
        "cluster_monitor"
    );
    static final TestSecurityConfig.Role ROLE_R_REMOTE = new TestSecurityConfig.Role("remote_indices_role_r").clusterPermissions(
        "cluster_composite_ops_ro",
        "cluster_monitor"
    ).indexPermissions("read", "indices:admin/shards/search_shards").on("index_r*");
    static final TestSecurityConfig.User USER_R = new TestSecurityConfig.User("remote_indices_user_r").referencedRoles(ROLE_R);

    static final String MATCH_ALL = "{\"source\": {\"query\": {\"match_all\": {}}, \"size\": 100}}";

    static final TestCertificates TEST_CERTIFICATES = new TestCertificates();

    @ClassRule
    public static final LocalCluster remoteCluster = new LocalCluster.Builder().certificates(TEST_CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .clusterName("remote_1")
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .roles(ROLE_A_REMOTE, ROLE_R_REMOTE)
        .indices(INDEX_R1)
        .build();

    static LocalCluster.Builder clusterBuilder() {
        return new LocalCluster.Builder().clusterManager(ClusterManager.SINGLE_REMOTE_CLIENT)
            .remote("remote_1", remoteCluster)
            .certificates(TEST_CERTIFICATES)
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(USER_A, USER_R)
            .roles(ROLE_A, ROLE_R)
            .indices(INDEX_A1, INDEX_B1)
            .plugin(MustacheModulePlugin.class);
    }

    @ClassRule
    public static final ClusterConfig.ClusterInstances clusters = new ClusterConfig.ClusterInstances(
        CrossClusterRemoteIndicesIntTests::clusterBuilder
    );

    final LocalCluster cluster;
    final ClusterConfig clusterConfig;

    public CrossClusterRemoteIndicesIntTests(ClusterConfig clusterConfig) {
        this.cluster = clusters.get(clusterConfig);
        this.clusterConfig = clusterConfig;
    }

    @Parameters(name = "{0}")
    public static Collection<Object[]> params() {
        List<Object[]> result = new ArrayList<>();
        for (ClusterConfig clusterConfig : ClusterConfig.values()) {
            result.add(new Object[] { clusterConfig });
        }
        return result;
    }

    @Test
    public void remoteIndex() {
        assertThat(
            searchTemplate(USER_A, "remote_1:index_r1"),
            containsExactly().andFromRemote("remote_1", INDEX_R1).at("hits.hits[*]._index")
        );
    }

    @Test
    public void localAndRemoteIndices() {
        assertThat(
            searchTemplate(USER_A, "index_a1,remote_1:index_r1"),
            containsExactly(INDEX_A1).andFromRemote("remote_1", INDEX_R1).at("hits.hits[*]._index")
        );
    }

    @Test
    public void localIndicesAreStillChecked() {
        assertThat(searchTemplate(USER_R, "index_a1,remote_1:index_r1"), isForbidden());
    }

    @Test
    public void notFailOnForbiddenKeepsTheRemoteIndices() {
        assumeTrue("do_not_fail_on_forbidden is set for the legacy evaluation", clusterConfig.legacyPrivilegeEvaluation);
        assertThat(
            searchTemplate(USER_A, "index_a1,index_b1,remote_1:index_r1"),
            containsExactly(INDEX_A1).andFromRemote("remote_1", INDEX_R1).at("hits.hits[*]._index")
        );
    }

    @Test
    public void remoteIndexOfAnActionThatDoesNotReportItIsCheckedHere() {
        // Get mappings does not report remote indices: the name is checked as a name of this cluster, as before.
        try (TestRestClient client = cluster.getRestClient(USER_A)) {
            TestRestClient.HttpResponse response = client.get("remote_1:index_r1/_mapping");
            if (clusterConfig.legacyPrivilegeEvaluation) {
                assertThat(response.getBody(), response.getStatusCode(), equalTo(403));
            } else {
                assertThat(response.getBody(), response.getStatusCode(), not(equalTo(200)));
            }
        }
    }

    @Test
    public void pointInTimeOnRemoteIndex() {
        assertThat(
            searchWithNewPointInTime(USER_A, "remote_1:index_r1"),
            containsExactly().andFromRemote("remote_1", INDEX_R1).at("hits.hits[*]._index")
        );
    }

    @Test
    public void pointInTimeOnLocalAndRemoteIndices() {
        assertThat(
            searchWithNewPointInTime(USER_A, "index_a1,remote_1:index_r1"),
            containsExactly(INDEX_A1).andFromRemote("remote_1", INDEX_R1).at("hits.hits[*]._index")
        );
    }

    @Test
    public void pointInTimeStillChecksLocalIndices() {
        try (TestRestClient client = cluster.getRestClient(USER_R)) {
            assertThat(client.post("index_a1,remote_1:index_r1/_search/point_in_time?keep_alive=1m"), isForbidden());
        }
    }

    private TestRestClient.HttpResponse searchWithNewPointInTime(TestSecurityConfig.User user, String indices) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            TestRestClient.HttpResponse created = client.post(indices + "/_search/point_in_time?keep_alive=1m");
            assertThat(created.getBody(), created.getStatusCode(), equalTo(200));
            String pitId = created.getTextFromJsonBody("/pit_id");
            return client.postJson("_search", "{\"pit\": {\"id\": \"" + pitId + "\"}, \"size\": 100}");
        }
    }

    private TestRestClient.HttpResponse searchTemplate(TestSecurityConfig.User user, String indices) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            return client.postJson(indices + "/_search/template", MATCH_ALL);
        }
    }
}
