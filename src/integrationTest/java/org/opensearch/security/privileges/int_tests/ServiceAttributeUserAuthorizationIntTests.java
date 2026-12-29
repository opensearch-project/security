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

import java.util.Arrays;
import java.util.Collection;

import org.junit.ClassRule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.data.TestIndex;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * An internal user with the attribute {@code service: "true"} gets the privileges of its roles, as any other user does.
 */
@RunWith(Parameterized.class)
public class ServiceAttributeUserAuthorizationIntTests {

    static final TestIndex REGULAR_INDEX = TestIndex.name("regular_index").documentCount(1).build();

    static final TestSecurityConfig.User SERVICE_ATTRIBUTE_USER = new TestSecurityConfig.User("service_attribute_user").attr(
        "service",
        "true"
    )
        .roles(
            new Role("service_attribute_role").clusterPermissions("cluster:monitor/health")
                .indexPermissions("read")
                .on(REGULAR_INDEX.name())
        );

    static LocalCluster.Builder clusterBuilder() {
        return new LocalCluster.Builder().singleNode().authc(AUTHC_HTTPBASIC_INTERNAL).users(SERVICE_ATTRIBUTE_USER).indices(REGULAR_INDEX);
    }

    @ClassRule
    public static final ClusterConfig.ClusterInstances clusterInstances = new ClusterConfig.ClusterInstances(
        ServiceAttributeUserAuthorizationIntTests::clusterBuilder
    );

    final LocalCluster cluster;

    @Test
    public void clusterActionGrantedByRole() {
        try (TestRestClient client = cluster.getRestClient(SERVICE_ATTRIBUTE_USER)) {
            assertThat(client.get("_cluster/health"), isOk());
        }
    }

    @Test
    public void regularIndexGrantedByRole() {
        try (TestRestClient client = cluster.getRestClient(SERVICE_ATTRIBUTE_USER)) {
            TestRestClient.HttpResponse response = client.get(REGULAR_INDEX.name() + "/_search");
            assertThat(response, isOk());
            assertThat(response.getBody(), response.getIntFromJsonBody("/hits/total/value"), equalTo(1));
        }
    }

    @Parameters(name = "{0}")
    public static Collection<Object[]> params() {
        return Arrays.stream(ClusterConfig.values()).map(config -> new Object[] { config }).toList();
    }

    public ServiceAttributeUserAuthorizationIntTests(ClusterConfig clusterConfig) {
        this.cluster = clusterInstances.get(clusterConfig);
    }
}
