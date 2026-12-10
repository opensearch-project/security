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

import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.certificate.TestCertificates;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.data.TestIndex;
import org.opensearch.test.framework.testplugins.remoteindices.RemoteIndicesTestPlugin;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.junit.Assume.assumeTrue;

/**
 * An action whose request names indices of other clusters ({@code remote:index}) and reports them as remote through
 * core's {@code TransportIndicesResolvingAction}: this
 * cluster checks only its own indices, as for a search, and the remote cluster checks the others when the action reads
 * them. An action that does not report them keeps the old behaviour.
 */
@RunWith(Parameterized.class)
public class RemoteIndicesDeclaredIntTests {

    static final TestIndex INDEX_A1 = TestIndex.name("index_a1").documentCount(1).seed(1).build();
    static final TestIndex INDEX_B1 = TestIndex.name("index_b1").documentCount(1).seed(2).build();
    static final TestIndex INDEX_R1 = TestIndex.name("index_r1").documentCount(1).seed(11).build();

    static final TestSecurityConfig.Role ROLE_A = new TestSecurityConfig.Role("remote_indices_role_a").clusterPermissions(
        "cluster_composite_ops_ro",
        "cluster_monitor"
    ).indexPermissions("read").on("index_a*");
    static final TestSecurityConfig.User USER_A = new TestSecurityConfig.User("remote_indices_user_a").referencedRoles(ROLE_A);

    static final TestSecurityConfig.Role ROLE_NONE = new TestSecurityConfig.Role("remote_indices_role_none").clusterPermissions(
        "cluster_composite_ops_ro",
        "cluster_monitor"
    );
    static final TestSecurityConfig.User USER_NONE = new TestSecurityConfig.User("remote_indices_user_none").referencedRoles(ROLE_NONE);

    static final TestCertificates TEST_CERTIFICATES = new TestCertificates();

    @ClassRule
    public static final LocalCluster remoteCluster = new LocalCluster.Builder().certificates(TEST_CERTIFICATES)
        .clusterManager(ClusterManager.SINGLENODE)
        .clusterName("remote_1")
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .roles(ROLE_A, ROLE_NONE)
        .indices(INDEX_R1)
        .build();

    static LocalCluster.Builder clusterBuilder() {
        return new LocalCluster.Builder().clusterManager(ClusterManager.SINGLE_REMOTE_CLIENT)
            .remote("remote_1", remoteCluster)
            .certificates(TEST_CERTIFICATES)
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(USER_A, USER_NONE)
            .roles(ROLE_A, ROLE_NONE)
            .indices(INDEX_A1, INDEX_B1)
            .plugin(RemoteIndicesTestPlugin.class);
    }

    @ClassRule
    public static final ClusterConfig.ClusterInstances clusters = new ClusterConfig.ClusterInstances(
        RemoteIndicesDeclaredIntTests::clusterBuilder
    );

    final LocalCluster cluster;
    final ClusterConfig clusterConfig;

    public RemoteIndicesDeclaredIntTests(ClusterConfig clusterConfig) {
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
    public void theRemoteIndicesOfADeclaringActionAreLeftToTheRemoteCluster() {
        TestRestClient.HttpResponse response = names(USER_A, "declaring", "remote_1:index_r1");
        assertThat(response.getBody(), response.getStatusCode(), equalTo(200));
        assertThat(response.getTextArrayFromJsonBody("/indices"), contains("remote_1:index_r1"));
    }

    @Test
    public void localAndRemoteIndicesOfADeclaringAction() {
        TestRestClient.HttpResponse response = names(USER_A, "declaring", "index_a1,remote_1:index_r1");
        assertThat(response.getBody(), response.getStatusCode(), equalTo(200));
        assertThat(response.getTextArrayFromJsonBody("/indices"), containsInAnyOrder("index_a1", "remote_1:index_r1"));
    }

    @Test
    public void theLocalIndicesOfADeclaringActionAreStillChecked() {
        TestRestClient.HttpResponse response = names(USER_NONE, "declaring", "index_a1,remote_1:index_r1");
        if (response.getStatusCode() == 200) {
            assertThat(response.getTextArrayFromJsonBody("/indices"), not(hasItem("index_a1")));
        } else {
            assertThat(response.getBody(), response.getStatusCode(), equalTo(403));
        }
    }

    @Test
    public void notFailOnForbiddenKeepsTheRemoteIndicesOfADeclaringAction() {
        assumeTrue("do_not_fail_on_forbidden is set for the legacy evaluation", clusterConfig.legacyPrivilegeEvaluation);
        TestRestClient.HttpResponse response = names(USER_A, "declaring", "index_a1,index_b1,remote_1:index_r1");
        assertThat(response.getBody(), response.getStatusCode(), equalTo(200));
        assertThat(response.getTextArrayFromJsonBody("/indices"), containsInAnyOrder("index_a1", "remote_1:index_r1"));
    }

    @Test
    public void theRemoteIndicesOfAnActionThatDoesNotDeclareThemAreCheckedHere() {
        TestRestClient.HttpResponse response = names(USER_A, "plain", "remote_1:index_r1");
        if (clusterConfig.legacyPrivilegeEvaluation) {
            assertThat(response.getBody(), response.getStatusCode(), equalTo(403));
        } else {
            assertThat(response.getBody(), response.getStatusCode(), not(equalTo(200)));
        }
    }

    private TestRestClient.HttpResponse names(TestSecurityConfig.User user, String kind, String indices) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            return client.get("_plugins/_remote_indices_test/" + kind + "/" + indices);
        }
    }
}
