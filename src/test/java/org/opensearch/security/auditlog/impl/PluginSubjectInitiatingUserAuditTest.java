/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auditlog.impl;

import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.search.SearchRequest;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.auditlog.AuditTestUtils;
import org.opensearch.security.auditlog.integration.TestAuditlogImpl;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests that a transport audit event names the plugin subject whose request runs as an injected user.
 */
public class PluginSubjectInitiatingUserAuditTest {

    private static final User PLUGIN_USER = new User("plugin:org.opensearch.security.test.JobPlugin");

    private final ClusterService clusterService = mock(ClusterService.class);
    private ThreadPool threadPool;
    private AbstractAuditLog auditLog;

    @Before
    public void setUp() {
        DiscoveryNode node = mock(DiscoveryNode.class);
        when(node.getHostAddress()).thenReturn("hostaddress");
        when(node.getId()).thenReturn("hostaddress");
        when(node.getHostName()).thenReturn("hostaddress");
        when(clusterService.localNode()).thenReturn(node);
        when(clusterService.getClusterName()).thenReturn(new ClusterName("cname"));
        threadPool = new ThreadPool(Settings.builder().put("node.name", "mock").build());
        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES, "NONE")
            .build();
        auditLog = AuditTestUtils.createAuditLog(settings, null, null, threadPool, null, clusterService);
        TestAuditlogImpl.clear();
    }

    @After
    public void tearDown() {
        ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS);
    }

    @Test
    public void injectedUserOverPluginSubjectNamesPluginSubjectAsInitiatingUser() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT, PLUGIN_USER);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("job_owner"));

        auditLog.logGrantedPrivileges("indices:data/read/search", new SearchRequest("index"), null);

        assertThat(TestAuditlogImpl.messages.size(), is(1));
        assertThat(TestAuditlogImpl.messages.get(0).getEffectiveUser(), is("job_owner"));
        assertThat(TestAuditlogImpl.messages.get(0).getInitiatingUser(), is(PLUGIN_USER.getName()));
    }

    @Test
    public void pluginSubjectRequestHasNoInitiatingUser() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT, PLUGIN_USER);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);

        auditLog.logGrantedPrivileges("indices:data/read/search", new SearchRequest("index"), null);

        assertThat(TestAuditlogImpl.messages.size(), is(1));
        assertThat(TestAuditlogImpl.messages.get(0).getInitiatingUser(), is(nullValue()));
    }
}
