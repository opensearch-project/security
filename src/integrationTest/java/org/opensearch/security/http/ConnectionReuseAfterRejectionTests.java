/*
* Copyright OpenSearch Contributors
* SPDX-License-Identifier: Apache-2.0
*
* The OpenSearch Contributors require contributions made to
* this file be licensed under the Apache-2.0 license or a
* compatible open source license.
*
*/
package org.opensearch.security.http;

import java.io.IOException;

import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;

import static org.apache.http.HttpStatus.SC_OK;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.opensearch.test.framework.cluster.TestRestClientConfiguration.getBasicAuthHeader;

/**
* A request rejected by the header verifier must not affect later requests sent on the same connection.
* All requests of a test share one HTTP client, because the fault only shows when the connection is reused.
*/
public class ConnectionReuseAfterRejectionTests {
    static final User TEST_USER = new User("test_user").password("s3cr3t-test-user-pw");

    static final AuthcDomain AUTHC_DOMAIN = new AuthcDomain("basic", 0).httpAuthenticatorWithChallenge("basic").backend("internal");

    /** No REST handler is registered for this path, so the request never reaches the security REST handler wrapper */
    static final String PATH_WITHOUT_HANDLER = "/.git/HEAD";

    static final String PATH_WITH_HANDLER = "/_opendistro/_security/authinfo";

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_DOMAIN)
        .users(TEST_USER)
        .build();

    @Test
    public void shouldAuthenticateOnConnectionThatCarriedUnauthenticatedRequestWithoutHandler() throws IOException {
        try (CloseableHttpClient httpClient = cluster.getClosableHttpClient(null)) {
            assertThat(execute(httpClient, PATH_WITHOUT_HANDLER, false), not(equalTo(SC_OK)));

            assertThat(execute(httpClient, PATH_WITH_HANDLER, true), equalTo(SC_OK));
        }
    }

    @Test
    public void shouldAuthenticateOnConnectionThatCarriedUnauthenticatedRequestWithHandler() throws IOException {
        try (CloseableHttpClient httpClient = cluster.getClosableHttpClient(null)) {
            assertThat(execute(httpClient, PATH_WITH_HANDLER, false), not(equalTo(SC_OK)));

            assertThat(execute(httpClient, PATH_WITH_HANDLER, true), equalTo(SC_OK));
        }
    }

    private static int execute(CloseableHttpClient httpClient, String path, boolean withCredentials) throws IOException {
        HttpGet request = new HttpGet(cluster.getHttpAddressAsURI().resolve(path));
        if (withCredentials) {
            request.addHeader(getBasicAuthHeader(TEST_USER.getName(), TEST_USER.getPassword()));
        }
        return httpClient.execute(request, response -> {
            EntityUtils.consume(response.getEntity());
            return response.getCode();
        });
    }
}
