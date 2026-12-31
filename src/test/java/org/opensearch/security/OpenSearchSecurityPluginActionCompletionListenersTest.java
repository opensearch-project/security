/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.security;

import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.List;

import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.env.Environment;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.filter.QueryCompletedAuditTaskListener;
import org.opensearch.security.ssl.OpenSearchSecuritySSLPlugin;
import org.opensearch.security.ssl.util.SSLConfigConstants;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.tasks.ActionCompletionListener;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;

public class OpenSearchSecurityPluginActionCompletionListenersTest {

    @Test
    public void nodeWithAuditLog_registersTheQueryCompletedListener() throws Exception {
        final List<ActionCompletionListener<?>> listeners = listenersOf(
            sslSettings().put(OpenSearchSecuritySSLPlugin.CLIENT_TYPE, "node").build()
        );
        assertThat(listeners.size(), is(1));
        assertThat(listeners.get(0), instanceOf(QueryCompletedAuditTaskListener.class));
    }

    @Test
    public void securityDisabled_registersNoListener() throws Exception {
        assertThat(listenersOf(Settings.builder().put(ConfigConstants.SECURITY_DISABLED, true).build()), is(empty()));
    }

    @Test
    public void sslOnly_registersNoListener() throws Exception {
        final Settings settings = sslSettings().put(OpenSearchSecuritySSLPlugin.CLIENT_TYPE, "node")
            .put(ConfigConstants.SECURITY_SSL_ONLY, true)
            .build();
        assertThat(listenersOf(settings), is(empty()));
    }

    @Test
    public void client_registersNoListener() throws Exception {
        assertThat(listenersOf(sslSettings().build()), is(empty()));
    }

    private static Settings.Builder sslSettings() {
        final Path home = FileHelper.resolveStore("ssl/kirk-keystore").path().getParent().getParent();
        return Settings.builder()
            .put(Environment.PATH_HOME_SETTING.getKey(), home)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_KEYSTORE_FILEPATH, FileHelper.resolveStore("ssl/kirk-keystore").path())
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ssl/truststore").path());
    }

    // The audit log is created in createComponents, which needs a running node, so it is set directly.
    private static List<ActionCompletionListener<?>> listenersOf(Settings settings) throws Exception {
        try (OpenSearchSecurityPlugin plugin = new OpenSearchSecurityPlugin(settings, null)) {
            final Field auditLog = OpenSearchSecurityPlugin.class.getDeclaredField("auditLog");
            auditLog.setAccessible(true);
            auditLog.set(plugin, mock(AuditLogImpl.class));
            return plugin.getActionCompletionListeners();
        }
    }
}
