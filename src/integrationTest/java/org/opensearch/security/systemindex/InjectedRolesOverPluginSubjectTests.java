/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.systemindex;

import java.util.Map;

import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.message.BasicHeader;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin1;
import org.opensearch.test.framework.TestSecurityConfig.AuthcDomain;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.RoleMapping;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.support.ConfigConstants.SECURITY_SYSTEM_INDICES_ENABLED_KEY;
import static org.opensearch.security.support.ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED;
import static org.opensearch.security.systemindex.sampleplugin.SystemIndexPlugin1.SYSTEM_INDEX_1;
import static org.opensearch.test.framework.TestSecurityConfig.User.USER_ADMIN;

/**
 * Roles that a plugin injects while its plugin subject is the user on the thread decide the access of the request, as
 * they do on a thread with no user.
 * <p>
 * Each subclass starts one cluster with one privileges evaluation type, with or without user injection by REST header.
 */
public abstract class InjectedRolesOverPluginSubjectTests {

    private static final AuthcDomain AUTHC_DOMAIN = new AuthcDomain("basic", 0).httpAuthenticatorWithChallenge("basic").backend("internal");

    /**
     * An index that the injected role can read and the plugin subject cannot.
     */
    protected static final String JOB_OWNER_INDEX = "job-owner-index";

    /**
     * The role that {@code RestSearchWithInjectedRolesAction} injects. It reads only the documents marked visible.
     */
    protected static final Role JOB_OWNER_ROLE = new Role("job_owner_role").clusterPermissions("cluster_composite_ops_ro")
        .indexPermissions("read")
        .dls("{\"term\": {\"visible\": true}}")
        .on(JOB_OWNER_INDEX);

    /**
     * A backend role that maps to {@link #JOB_OWNER_ROLE}, so an injected user with it would read the job owner's index.
     */
    protected static final String JOB_OWNER_BACKEND_ROLE = "job_owner_backend_role";

    /**
     * A user with no index permissions.
     */
    protected static final User NO_INDEX_ACCESS_USER = new User("no_index_access_user");

    private final LocalCluster cluster;

    /**
     * Creates the tests for a cluster.
     *
     * @param cluster the cluster under test
     */
    protected InjectedRolesOverPluginSubjectTests(LocalCluster cluster) {
        this.cluster = cluster;
    }

    /**
     * Returns a single node cluster with the test plugin installed and system index protection enabled.
     *
     * @param privilegesEvaluationType {@code legacy} or {@code v4}
     * @param injectUserEnabled whether a REST request can inject a user by header
     * @return the cluster
     */
    protected static LocalCluster newCluster(String privilegesEvaluationType, boolean injectUserEnabled) {
        return new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
            .anonymousAuth(false)
            .authc(AUTHC_DOMAIN)
            .users(USER_ADMIN, NO_INDEX_ACCESS_USER)
            .roles(JOB_OWNER_ROLE)
            .rolesMapping(new RoleMapping(JOB_OWNER_ROLE.getName()).backendRoles(JOB_OWNER_BACKEND_ROLE))
            .privilegesEvaluationType(privilegesEvaluationType)
            .plugin(SystemIndexPlugin1.class)
            .nodeSettings(Map.of(SECURITY_SYSTEM_INDICES_ENABLED_KEY, true, SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, injectUserEnabled))
            .build();
    }

    /**
     * Indexes a visible and a hidden document into the job owner's index, and one document into the plugin's system
     * index.
     */
    @Before
    public void indexDocuments() {
        try (TestRestClient client = cluster.getRestClient(cluster.getAdminCertificate())) {
            index(client, JOB_OWNER_INDEX + "/_doc/visible", "{\"visible\": true}");
            index(client, JOB_OWNER_INDEX + "/_doc/hidden", "{\"visible\": false}");
            index(client, SYSTEM_INDEX_1 + "/_doc/1", "{\"field\": \"value\"}");
        }
    }

    @Test
    public void injectedRolesGiveAccessThatPluginSubjectDoesNotHave() {
        HttpResponse response = get("search-with-injected-roles/" + JOB_OWNER_INDEX);

        assertThat(response.getBody(), response.getStatusCode(), equalTo(RestStatus.OK.getStatus()));
        // The document level security of the injected role applies, so only the visible document is found
        assertThat(response.getTextFromJsonBody("/hits/total/value"), equalTo("1"));
        assertThat(response.getTextFromJsonBody("/hits/hits/0/_id"), equalTo("visible"));
    }

    @Test
    public void injectedRolesRemoveAccessOfPluginSubjectToItsSystemIndex() {
        HttpResponse response = get("search-with-injected-roles/" + SYSTEM_INDEX_1);

        assertThat(response.getBody(), response.getStatusCode(), equalTo(RestStatus.FORBIDDEN.getStatus()));
        assertThat(response.getBody(), containsString("no permissions for [indices:data/read/search]"));
    }

    @Test
    public void pluginSubjectWithoutInjectedRolesKeepsItsOwnAccess() {
        HttpResponse ownIndex = get("search-on-system-index/" + SYSTEM_INDEX_1);
        HttpResponse jobOwnerIndex = get("search-on-system-index/" + JOB_OWNER_INDEX);

        assertThat(ownIndex.getBody(), ownIndex.getStatusCode(), equalTo(RestStatus.OK.getStatus()));
        assertThat(jobOwnerIndex.getBody(), jobOwnerIndex.getStatusCode(), equalTo(RestStatus.FORBIDDEN.getStatus()));
    }

    /**
     * The header can inject a user only on the clusters that enable user injection by REST header, so only those legs
     * show that the plugin subject drops it. On the other legs the header has no effect at all.
     */
    @Test
    public void injectedUserHeaderIsDroppedByPluginSubject() {
        HttpResponse response = get(
            "search-on-system-index/" + JOB_OWNER_INDEX,
            new BasicHeader(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "job_owner|" + JOB_OWNER_BACKEND_ROLE)
        );

        assertThat(response.getBody(), response.getStatusCode(), equalTo(RestStatus.FORBIDDEN.getStatus()));
        assertThat(response.getBody(), containsString("no permissions for [indices:data/read/search]"));
    }

    private static void index(TestRestClient client, String path, String document) {
        HttpResponse response = client.putJson(path + "?refresh=true", document);
        assertThat(response.getBody(), response.getStatusCode() / 100, equalTo(2));
    }

    private HttpResponse get(String path, Header... headers) {
        try (TestRestClient client = cluster.getRestClient(NO_INDEX_ACCESS_USER)) {
            return client.get(path, headers);
        }
    }
}
