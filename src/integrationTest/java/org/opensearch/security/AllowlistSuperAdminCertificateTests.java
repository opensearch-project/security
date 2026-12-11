/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security;

import java.io.File;
import java.nio.file.Files;
import java.util.List;

import org.awaitility.Awaitility;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;

/**
 * Verifies that the SuperAdmin certificate is not subject to the REST API allowlist on the endpoints that skip
 * authentication (whoami and health), so that securityadmin keeps working while the allowlist is enabled.
 * See https://github.com/opensearch-project/security/issues/6810
 */
public class AllowlistSuperAdminCertificateTests {

    private static final String ALLOWLIST = """
        _meta:
          type: "allowlist"
          config_version: 2
        config:
          enabled: true
          requests:
            /_cat/nodes:
              - GET
        """;

    private static final List<String> SKIP_AUTHENTICATION_PATHS = List.of(
        "_plugins/_security/whoami",
        "_plugins/_security/health",
        "_opendistro/_security/health"
    );

    static final User USER = new User("all_access_user").roles(ALL_ACCESS);

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(USER)
        .build();

    @ClassRule
    public static final TemporaryFolder configurationDirectory = new TemporaryFolder();

    private static File allowlistFile;

    @BeforeClass
    public static void enableAllowlist() throws Exception {
        allowlistFile = configurationDirectory.newFile("allowlist.yml");
        Files.writeString(allowlistFile.toPath(), ALLOWLIST);

        assertThat(securityAdminLauncher().updateConfiguration(allowlistFile, "allowlist"), equalTo(0));

        try (TestRestClient client = cluster.getRestClient(USER)) {
            Awaitility.await()
                .alias("Waiting for the allowlist to be enabled.")
                .until(() -> client.get("_cat/plugins").getStatusCode(), equalTo(403));
        }
    }

    @Test
    public void superAdminCertificate_canCallEndpointsThatSkipAuthentication() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            for (String path : SKIP_AUTHENTICATION_PATHS) {
                client.get(path).assertStatusCode(200);
                client.post(path).assertStatusCode(200);
            }

            HttpResponse response = client.get("_plugins/_security/whoami");
            assertThat(response.getBooleanFromJsonBody("/is_admin"), equalTo(true));
        }
    }

    @Test
    public void superAdminCertificate_canCallEndpointsThatAreNotAllowlisted() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            client.get("_cat/plugins").assertStatusCode(200);
        }
    }

    @Test
    public void nonSuperAdminUser_isStillSubjectToAllowlist() {
        try (TestRestClient client = cluster.getRestClient(USER)) {
            for (String path : SKIP_AUTHENTICATION_PATHS) {
                client.get(path).assertStatusCode(403);
                client.post(path).assertStatusCode(403);
            }
            client.get("_cat/plugins").assertStatusCode(403);
            client.get("_cat/nodes").assertStatusCode(200);
        }
    }

    @Test
    public void securityAdminTool_worksWhileAllowlistIsEnabled() throws Exception {
        assertThat(securityAdminLauncher().updateConfiguration(allowlistFile, "allowlist"), equalTo(0));
    }

    private static SecurityAdminLauncher securityAdminLauncher() {
        return new SecurityAdminLauncher(cluster.getHttpPort(), cluster.getTestCertificates(), cluster.getClusterName());
    }
}
