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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;

import com.google.common.base.Joiner;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.ExpectedException;

import org.opensearch.action.admin.cluster.settings.ClusterUpdateSettingsRequest;
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.Settings.Builder;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auditlog.AuditTestUtils;
import org.opensearch.security.auditlog.helper.MockRestRequest;
import org.opensearch.security.auditlog.integration.TestAuditlogImpl;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.test.AbstractSecurityUnitTest;
import org.opensearch.transport.TransportRequest;

import static org.hamcrest.CoreMatchers.containsString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class DisabledCategoriesTest {

    ClusterService cs = mock(ClusterService.class);
    DiscoveryNode dn = mock(DiscoveryNode.class);

    @Rule
    public ExpectedException thrown = ExpectedException.none();

    @Before
    public void setup() {
        when(dn.getHostAddress()).thenReturn("hostaddress");
        when(dn.getId()).thenReturn("hostaddress");
        when(dn.getHostName()).thenReturn("hostaddress");
        when(cs.localNode()).thenReturn(dn);
        when(cs.getClusterName()).thenReturn(new ClusterName("cname"));
        TestAuditlogImpl.clear();
    }

    @Test
    public void invalidRestCategoryConfigurationTest() {
        thrown.expect(IllegalArgumentException.class);

        Builder settingsBuilder = Settings.builder();
        settingsBuilder.put("plugins.security.audit.type", TestAuditlogImpl.class.getName());
        settingsBuilder.put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES, "nonexistent");

        AuditTestUtils.createAuditLog(settingsBuilder.build(), null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
    }

    @Test
    public void invalidTransportCategoryConfigurationTest() {
        thrown.expect(IllegalArgumentException.class);

        Builder settingsBuilder = Settings.builder();
        settingsBuilder.put("plugins.security.audit.type", TestAuditlogImpl.class.getName());
        settingsBuilder.put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "nonexistent");
        AuditTestUtils.createAuditLog(settingsBuilder.build(), null, null, AbstractSecurityUnitTest.MOCK_POOL, null, cs);
    }

    @Test
    public void enableAllCategoryTest() throws Exception {
        final Builder settingsBuilder = Settings.builder();

        settingsBuilder.put("plugins.security.audit.type", TestAuditlogImpl.class.getName());
        settingsBuilder.put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "NONE");
        settingsBuilder.put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES, "NONE");

        // we use the debug output, no OpenSearch client is needed. Also, we
        // do not need to close.
        AbstractAuditLog auditLog = AuditTestUtils.createAuditLog(
            settingsBuilder.build(),
            null,
            null,
            AbstractSecurityUnitTest.MOCK_POOL,
            null,
            cs
        );
        logAll(auditLog);

        // we're using the ExecutorService in AuditLogImpl, so we need to wait
        // until all tasks are finished before we can check the result
        auditLog.close();

        String result = TestAuditlogImpl.sb.toString();

        Assert.assertTrue(
            AuditCategory.values() + "#" + result,
            categoriesPresentInLog(result, filterUntestableCategories(AuditCategory.values()))
        );

        Assert.assertThat(result, containsString("testuser.rest.succeededlogin"));
        Assert.assertThat(result, containsString("testuser.rest.failedlogin"));
        Assert.assertThat(result, containsString("privilege.missing"));
        Assert.assertThat(result, containsString("action.indexattempt"));
        Assert.assertThat(result, containsString("action.transport.ssl"));
        Assert.assertThat(result, containsString("action.success"));
        Assert.assertThat(result, containsString("Empty"));
    }

    @Test
    public void disableSingleCategoryTest() throws Exception {
        for (AuditCategory category : AuditCategory.values()) {
            TestAuditlogImpl.clear();
            checkCategoriesDisabled(category);
        }
    }

    @Test
    public void disableAllCategoryTest() throws Exception {
        checkCategoriesDisabled(AuditCategory.values());
    }

    @Test
    public void disableSomeCategoryTest() throws Exception {
        checkCategoriesDisabled(AuditCategory.AUTHENTICATED, AuditCategory.BAD_HEADERS, AuditCategory.FAILED_LOGIN);
    }

    /*@After
    public void restoreOut() {
    	System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out)));
    }*/

    protected void checkCategoriesDisabled(AuditCategory... disabledCategories) throws Exception {

        List<String> categoryNames = new LinkedList<>();
        for (AuditCategory category : disabledCategories) {
            categoryNames.add(category.name().toLowerCase());
        }
        String disabledCategoriesString = Joiner.on(",").join(categoryNames);

        Builder settingsBuilder = Settings.builder();
        settingsBuilder.put("plugins.security.audit.type", TestAuditlogImpl.class.getName());
        settingsBuilder.put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, disabledCategoriesString);
        settingsBuilder.put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES, disabledCategoriesString);

        // we use the debug output, no OpenSearch client is needed. Also, we
        // do not need to close.
        AbstractAuditLog auditLog = AuditTestUtils.createAuditLog(
            settingsBuilder.build(),
            null,
            null,
            AbstractSecurityUnitTest.MOCK_POOL,
            null,
            cs
        );
        logAll(auditLog);

        auditLog.close();

        String result = TestAuditlogImpl.sb.toString();

        List<AuditCategory> allButDisablesCategories = new LinkedList<>(Arrays.asList(AuditCategory.values()));
        allButDisablesCategories.removeAll(Arrays.asList(disabledCategories));

        Assert.assertFalse(categoriesPresentInLog(result, disabledCategories));
        Assert.assertTrue(
            categoriesPresentInLog(result, filterUntestableCategories(allButDisablesCategories.toArray(new AuditCategory[] {})))
        );
    }

    protected boolean categoriesPresentInLog(String result, AuditCategory... categories) {
        // since we're logging a JSON structure, whitespaces between keys and
        // values must not matter
        result = result.replaceAll(" ", "");
        for (AuditCategory category : categories) {
            if (!result.contains("\"" + AuditMessage.CATEGORY + "\":\"" + category.name() + "\"")) {
                return false;
            }
        }
        return true;
    }

    protected void logAll(AuditLog auditLog) {
        logRestFailedLogin(auditLog);
        logRestBadHeaders(auditLog);
        logRestSSLException(auditLog);
        logRestSucceededLogin(auditLog);

        logMissingPrivileges(auditLog);
        logSecurityIndexAttempt(auditLog);
        logAuthenticatedRequest(auditLog);

        logTransportSSLException(auditLog);
        logTransportBadHeaders(auditLog);

        logIndexEvent(auditLog);

        logClusterSettingsChange(auditLog);
        logIndexSettingsChange(auditLog);
    }

    protected void logRestSucceededLogin(AuditLog auditLog) {
        auditLog.logSucceededLogin(
            "testuser.rest.succeededlogin",
            false,
            "testuser.rest.succeededlogin",
            new MockRestRequest().asSecurityRequest()
        );
    }

    protected void logRestFailedLogin(AuditLog auditLog) {
        auditLog.logFailedLogin("testuser.rest.failedlogin", false, "testuser.rest.failedlogin", new MockRestRequest().asSecurityRequest());
    }

    protected void logMissingPrivileges(AuditLog auditLog) {
        auditLog.logMissingPrivileges("privilege.missing", new TransportRequest.Empty(), null);
    }

    protected void logTransportBadHeaders(AuditLog auditLog) {
        auditLog.logBadHeaders(new TransportRequest.Empty(), "action", null);
    }

    protected void logRestBadHeaders(AuditLog auditLog) {
        auditLog.logBadHeaders(new MockRestRequest().asSecurityRequest());
    }

    protected void logSecurityIndexAttempt(AuditLog auditLog) {
        auditLog.logSecurityIndexAttempt(new TransportRequest.Empty(), "action.indexattempt", null);
    }

    protected void logRestSSLException(AuditLog auditLog) {
        auditLog.logSSLException(new MockRestRequest().asSecurityRequest(), new Exception());
    }

    protected void logTransportSSLException(AuditLog auditLog) {
        auditLog.logSSLException(new TransportRequest.Empty(), new Exception(), "action.transport.ssl", null);
    }

    protected void logAuthenticatedRequest(AuditLog auditLog) {
        auditLog.logGrantedPrivileges("action.success", new TransportRequest.Empty(), null);
    }

    protected void logIndexEvent(AuditLog auditLog) {
        auditLog.logIndexEvent("indices:admin/test/action", new TransportRequest.Empty(), null);
    }

    protected void logClusterSettingsChange(AuditLog auditLog) {
        ClusterUpdateSettingsRequest request = new ClusterUpdateSettingsRequest();
        request.persistentSettings(Settings.builder().put("cluster.max_shards_per_node", "2000").build());
        auditLog.logSettingsChange("cluster:admin/settings/update", request, null);
    }

    protected void logIndexSettingsChange(AuditLog auditLog) {
        UpdateSettingsRequest request = new UpdateSettingsRequest();
        request.settings(Settings.builder().put("index.number_of_replicas", "2").build());
        auditLog.logSettingsChange("indices:admin/settings/update", request, null);
    }

    /**
     * Filters out categories that logAll() does not generate events for:
     * compliance categories (tested separately), API_TOKEN_WRITE, REQUEST_AUDIT,
     * TRANSPORT_AUDIT, RESOURCE_* categories (require resource sharing subsystem),
     * and QUERY_COMPLETED (emitted by the PPL task-completion listener, not a direct logAll() call).
     */
    private static final AuditCategory[] filterUntestableCategories(AuditCategory[] cats) {
        List<AuditCategory> retval = new ArrayList<AuditCategory>();
        for (AuditCategory c : cats) {
            if (!c.toString().startsWith("COMPLIANCE")
                && c != AuditCategory.API_TOKEN_WRITE
                && c != AuditCategory.REQUEST_AUDIT
                && c != AuditCategory.TRANSPORT_AUDIT
                && c != AuditCategory.RESOURCE_ACCESS_GRANTED
                && c != AuditCategory.RESOURCE_ACCESS_DENIED
                && c != AuditCategory.RESOURCE_SHARING_CHANGED
                && c != AuditCategory.QUERY_COMPLETED) {
                retval.add(c);
            }
        }
        return retval.toArray(new AuditCategory[0]);
    }

}
