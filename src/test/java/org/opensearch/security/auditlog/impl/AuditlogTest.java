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

package org.opensearch.security.auditlog.impl;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.opensearch.action.admin.cluster.health.ClusterHealthRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.auditlog.AuditTestUtils;
import org.opensearch.security.auditlog.config.AuditConfig;
import org.opensearch.security.auditlog.helper.RetrySink;
import org.opensearch.security.auditlog.integration.TestAuditlogImpl;
import org.opensearch.security.filter.SecurityRequestChannel;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.test.AbstractSecurityUnitTest;
import org.opensearch.transport.TransportRequest;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class AuditlogTest {

    ClusterService cs = mock(ClusterService.class);
    DiscoveryNode dn = mock(DiscoveryNode.class);

    @Before
    public void setup() {
        when(dn.getHostAddress()).thenReturn("hostaddress");
        when(dn.getId()).thenReturn("hostaddress");
        when(dn.getHostName()).thenReturn("hostaddress");
        when(cs.localNode()).thenReturn(dn);
        when(cs.getClusterName()).thenReturn(new ClusterName("cname"));
    }

    @Test
    public void testClusterHealthRequest() {
        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        TestAuditlogImpl.clear();
        al.logGrantedPrivileges("indices:data/read/search", new ClusterHealthRequest(), null);
        assertThat(TestAuditlogImpl.messages.size(), is(1));
    }

    @Test
    public void testSearchRequest() {

        SearchRequest sr = new SearchRequest();
        sr.indices("index1", "logstash*");

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        TestAuditlogImpl.clear();
        al.logGrantedPrivileges("indices:data/read/search", sr, null);
        assertThat(TestAuditlogImpl.messages.size(), is(1));
    }

    @Test
    public void testSslException() {

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS, true)
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        TestAuditlogImpl.clear();
        al.logSSLException(null, new Exception("test rest"));
        al.logSSLException(null, new Exception("test rest"), null, null);
        assertThat(TestAuditlogImpl.messages.size(), is(2));
    }

    @Test
    public void testRetry() {

        RetrySink.init();

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", RetrySink.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS, true)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_COUNT, 10)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_DELAY_MS, 500)
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        al.logSSLException(null, new Exception("test retry"));
        Assert.assertNotNull(RetrySink.getMsg());
        Assert.assertTrue(RetrySink.getMsg().toJson().contains("test retry"));
    }

    @Test
    public void testNoRetry() {

        RetrySink.init();

        Settings settings = Settings.builder()
            .put("plugins.security.audit.type", RetrySink.class.getName())
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS, true)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_COUNT, 0)
            .put(ConfigConstants.SECURITY_AUDIT_RETRY_DELAY_MS, 500)
            .build();
        AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        al.logSSLException(null, new Exception("test retry"));
        Assert.assertNull(RetrySink.getMsg());
    }

    @Test
    public void testRestFilterEnabledCheck() {
        final Settings settings = Settings.builder().put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, false).build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        for (AuditCategory category : AuditCategory.values()) {
            Assert.assertFalse(al.checkRestFilter(category, "user", mock(SecurityRequestChannel.class)));
        }
    }

    @Test
    public void testTransportFilterEnabledCheck() {
        final Settings settings = Settings.builder().put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, false).build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        for (AuditCategory category : AuditCategory.values()) {
            Assert.assertFalse(al.checkTransportFilter(category, "action", "user", mock(TransportRequest.class)));
        }
    }

    @Test
    public void testTransportFilterMonitorActionsCheck() {
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
        for (AuditCategory category : AuditCategory.values()) {
            Assert.assertTrue(al.checkTransportFilter(category, "cluster:monitor/any", "user", mock(TransportRequest.class)));
            Assert.assertTrue(al.checkTransportFilter(category, "indices:data/any", "user", mock(TransportRequest.class)));
            Assert.assertFalse(al.checkTransportFilter(category, "internal:any", "user", mock(TransportRequest.class)));

        }
    }

    @Test
    public void testUnifiedDisabledCategoriesSuppressesTransport() {
        // Unified disables FAILED_LOGIN — verify it's suppressed at transport layer
        // Also set empty split to isolate the unified behavior
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .putList("plugins.security.audit.config.disabled_categories", "FAILED_LOGIN")
            .putList("plugins.security.audit.config.disabled_transport_categories")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);

        // FAILED_LOGIN should be suppressed (in unified)
        Assert.assertFalse(al.checkTransportFilter(AuditCategory.FAILED_LOGIN, "action", "user", mock(TransportRequest.class)));
        // AUTHENTICATED should NOT be suppressed (not in unified, and split transport is empty)
        Assert.assertTrue(al.checkTransportFilter(AuditCategory.AUTHENTICATED, "action", "user", mock(TransportRequest.class)));
    }

    @Test
    public void testUnifiedDisabledCategoriesSuppressesRest() {
        // Unified disables GRANTED_PRIVILEGES — verify it's suppressed at REST layer
        // Also set empty split to isolate the unified behavior
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .putList("plugins.security.audit.config.disabled_categories", "GRANTED_PRIVILEGES")
            .putList("plugins.security.audit.config.disabled_rest_categories")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);

        // GRANTED_PRIVILEGES should be suppressed (in unified)
        Assert.assertFalse(al.checkRestFilter(AuditCategory.GRANTED_PRIVILEGES, "user", mock(SecurityRequestChannel.class)));
        // FAILED_LOGIN should NOT be suppressed (not in unified, and split rest is empty)
        Assert.assertTrue(al.checkRestFilter(AuditCategory.FAILED_LOGIN, "user", mock(SecurityRequestChannel.class)));
    }

    @Test
    public void testUnifiedAndSplitWorkInTandem() {
        // Unified has MISSING_PRIVILEGES disabled
        // Split has AUTHENTICATED (rest) and FAILED_LOGIN (transport) disabled
        // Both should apply (union) — all three categories should be suppressed on their respective layers
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true)
            .putList("plugins.security.audit.config.disabled_categories", "MISSING_PRIVILEGES")
            .putList("plugins.security.audit.config.disabled_rest_categories", "AUTHENTICATED")
            .putList("plugins.security.audit.config.disabled_transport_categories", "FAILED_LOGIN")
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);

        // MISSING_PRIVILEGES suppressed on both layers (in unified)
        Assert.assertFalse(al.checkTransportFilter(AuditCategory.MISSING_PRIVILEGES, "action", "user", mock(TransportRequest.class)));
        Assert.assertFalse(al.checkRestFilter(AuditCategory.MISSING_PRIVILEGES, "user", mock(SecurityRequestChannel.class)));

        // AUTHENTICATED suppressed on REST (in split rest), but NOT on transport
        Assert.assertFalse(al.checkRestFilter(AuditCategory.AUTHENTICATED, "user", mock(SecurityRequestChannel.class)));
        Assert.assertTrue(al.checkTransportFilter(AuditCategory.AUTHENTICATED, "action", "user", mock(TransportRequest.class)));

        // FAILED_LOGIN suppressed on transport (in split transport), but NOT on REST
        Assert.assertFalse(al.checkTransportFilter(AuditCategory.FAILED_LOGIN, "action", "user", mock(TransportRequest.class)));
        Assert.assertTrue(al.checkRestFilter(AuditCategory.FAILED_LOGIN, "user", mock(SecurityRequestChannel.class)));
    }

    @Test
    public void testInvalidCategoryNameThrowsException() {
        // Invalid category name should throw IllegalArgumentException during parse
        final Settings settings = Settings.builder().putList("plugins.security.audit.config.disabled_categories", "BOGUS_CATEGORY").build();
        try {
            AuditConfig.Filter.from(settings);
            Assert.fail("Expected IllegalArgumentException for invalid category");
        } catch (IllegalArgumentException e) {
            // expected
        }
    }

    @Test
    public void testAuditConfigBodyLoggingExclusionsAndActionGroupsAreMergedWithNodeLevel() {
        // Node-level values (opensearch.yml / cluster settings) must survive audit-config
        // reloads and take precedence, but audit-config values (Audit API / audit.yml) must
        // also take effect instead of being silently discarded.
        final Settings settings = Settings.builder()
            .put("plugins.security.audit.type", TestAuditlogImpl.class.getName())
            .build();
        final AbstractAuditLog al = AuditTestUtils.createAuditLog(settings, null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);

        // Simulate node-level configuration (one exclusion overlaps audit-config's)
        al.setNodeBodyLoggingExclusions(List.of("/node-level/*", "/audit-config/*"));
        al.setNodeActionGroups(Map.of("NODE_GROUP", List.of("indices:data/write/*")));

        // Simulate audit-config values supplied via the Audit API / audit.yml
        final Map<String, Object> properties = new HashMap<>();
        properties.put("body_logging_exclusions", List.of("/audit-config/*"));
        properties.put("action_groups", Map.of("AUDIT_GROUP", List.of("indices:data/read/*")));
        final AuditConfig.Filter auditConfigFilter = AuditConfig.from(properties);

        // Reload the audit config (security index reload) — merge, don't overwrite
        al.onAuditConfigFilterChanged(auditConfigFilter);

        // Both sources take effect
        Assert.assertTrue("audit-config body logging exclusion should be retained",
            auditConfigFilter.getBodyLoggingExclusions().contains("/audit-config/*"));
        Assert.assertTrue("node-level body logging exclusion should be applied",
            auditConfigFilter.getBodyLoggingExclusions().contains("/node-level/*"));

        // Overlapping exclusion is stored once (deduped), not accumulated
        final List<String> exclusions = auditConfigFilter.getBodyLoggingExclusions();
        Assert.assertEquals(2, exclusions.size());
        Assert.assertEquals(1, Collections.frequency(exclusions, "/audit-config/*"));

        // Node-level wins on action-group key conflicts; both groups preserved otherwise
        Assert.assertTrue("audit-config action group should be retained",
            auditConfigFilter.getActionGroups().containsKey("AUDIT_GROUP"));
        Assert.assertTrue("node-level action group should be applied",
            auditConfigFilter.getActionGroups().containsKey("NODE_GROUP"));
        Assert.assertEquals(2, auditConfigFilter.getActionGroups().size());
    }
}
