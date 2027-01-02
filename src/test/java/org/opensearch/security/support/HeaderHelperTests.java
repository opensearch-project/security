/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.support;

import org.apache.lucene.tests.util.LuceneTestCase;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.auditlog.AuditLog.Origin;

public class HeaderHelperTests extends LuceneTestCase {

    public void testLocalOriginRequiresDirectExecutionOrSameClusterTransport() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);
        assertFalse(HeaderHelper.isLocallyInitiatedRequest(context));
        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, Origin.LOCAL.toString());
        assertTrue(HeaderHelper.isDirectRequest(context));
        assertFalse(HeaderHelper.isLocalClusterNodeRequest(context));
        assertTrue(HeaderHelper.isLocallyInitiatedRequest(context));

        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE, "transport");
        assertFalse(HeaderHelper.isLocallyInitiatedRequest(context));
        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST, Boolean.TRUE);
        assertTrue(HeaderHelper.isLocallyInitiatedRequest(context));
    }

    public void testRestRequestForwardedBySameClusterNodeKeepsRestOrigin() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);
        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, Origin.REST.toString());
        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE, "transport");
        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST, Boolean.TRUE);
        assertTrue(HeaderHelper.isLocalClusterNodeRequest(context));
        assertFalse(HeaderHelper.isLocallyInitiatedRequest(context));
    }

    public void testPrivilegedConfigRequestRequiresTrustedHeader() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);
        assertFalse(HeaderHelper.isPrivilegedConfigRequest(context));

        context.putHeader(ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER, "true");
        assertTrue(HeaderHelper.isPrivilegedConfigRequest(context));

        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE, "transport");
        assertFalse(HeaderHelper.isPrivilegedConfigRequest(context));

        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST, Boolean.TRUE);
        assertTrue(HeaderHelper.isPrivilegedConfigRequest(context));
    }

    public void testPrivilegedConfigRequestRequiresExactValue() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);
        context.putHeader(ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER, "TRUE");
        assertFalse(HeaderHelper.isPrivilegedConfigRequest(context));
    }

    public void testLocalClusterNodeRequest() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);

        assertFalse(HeaderHelper.isLocalClusterNodeRequest(context));

        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST, Boolean.TRUE);

        assertTrue(HeaderHelper.isLocalClusterNodeRequest(context));
        assertFalse(HeaderHelper.isRemoteClusterNodeRequest(context));
    }

    public void testDualModeRequest() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);
        assertFalse(HeaderHelper.isDualModeRequest(context));

        try (ThreadContext.StoredContext ignored = context.stashContext()) {
            context.putTransient(ConfigConstants.SECURITY_SSL_DUAL_MODE_SKIP_SECURITY, Boolean.TRUE);
            assertTrue(HeaderHelper.isDualModeRequest(context));
        }

        assertFalse(HeaderHelper.isDualModeRequest(context));
    }

    public void testRemoteClusterNodeRequest() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);

        assertFalse(HeaderHelper.isRemoteClusterNodeRequest(context));

        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST, Boolean.TRUE);

        assertTrue(HeaderHelper.isRemoteClusterNodeRequest(context));
        assertFalse(HeaderHelper.isLocalClusterNodeRequest(context));
    }
}
