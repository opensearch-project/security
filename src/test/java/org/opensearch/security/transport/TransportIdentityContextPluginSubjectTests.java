/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.transport;

import java.util.Map;

import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.UserInjector;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.security.user.UserFactory;
import org.opensearch.threadpool.ThreadPool;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests which identity a transport request carries when values are injected while a plugin subject is on the thread.
 */
public class TransportIdentityContextPluginSubjectTests {

    private static final String INJECTED_ROLES = "job_owner|job_owner_role";

    private final ThreadContext senderContext = new ThreadContext(Settings.EMPTY);
    private final User pluginUser = new User("plugin:org.opensearch.security.test.JobPlugin");

    @Test
    public void injectedRolesReachOtherNodeInsteadOfPluginSubject() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, INJECTED_ROLES);

        ThreadContext receiverContext = sendToOtherNode(TransportIdentityContext.capture(senderContext));

        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), is(nullValue()));
        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES), equalTo(INJECTED_ROLES));
    }

    @Test
    public void injectedRolesReachSameNodeInsteadOfPluginSubject() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, INJECTED_ROLES);

        TransportIdentityContext identityContext = TransportIdentityContext.capture(senderContext);
        try (ThreadContext.StoredContext ignored = senderContext.stashContext()) {
            identityContext.propagate(senderContext, true);

            assertThat(senderContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), is(nullValue()));
            assertThat(senderContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES), equalTo(INJECTED_ROLES));
        }
    }

    @Test
    public void pluginSubjectReachesSameNodeAsPluginSubject() {
        putPluginSubject();

        TransportIdentityContext identityContext = TransportIdentityContext.capture(senderContext);
        try (ThreadContext.StoredContext ignored = senderContext.stashContext()) {
            identityContext.propagate(senderContext, true);

            assertThat(senderContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), sameInstance(pluginUser));
            assertThat(senderContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT), sameInstance(pluginUser));
        }
    }

    @Test
    public void malformedInjectedRolesKeepPluginSubject() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner");

        ThreadContext receiverContext = sendToOtherNode(TransportIdentityContext.capture(senderContext));

        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), equalTo(pluginUser));
        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES), is(nullValue()));
    }

    @Test
    public void reservedInjectedNameFailsTheRequest() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "plugin:other|role");

        assertThrows(OpenSearchSecurityException.class, () -> TransportIdentityContext.capture(senderContext));
    }

    @Test
    public void injectedRolesKeepUserThatPluginSubjectDidNotSet() {
        User pluginNamedUser = new User(pluginUser.getName());
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, pluginNamedUser);
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, INJECTED_ROLES);

        ThreadContext receiverContext = sendToOtherNode(TransportIdentityContext.capture(senderContext));

        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), equalTo(pluginNamedUser));
        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES), is(nullValue()));
    }

    @Test
    public void injectedUserReachesOtherNodeWhenUserInjectionIsEnabled() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "job_owner|backend_role");

        ThreadContext receiverContext = sendToOtherNode(TransportIdentityContext.capture(senderContext, userInjector(true)));

        User user = receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        assertThat(user.getName(), equalTo("job_owner"));
    }

    @Test
    public void injectedUserKeepsPluginSubjectWhenUserInjectionIsDisabled() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "job_owner|backend_role");

        ThreadContext receiverContext = sendToOtherNode(TransportIdentityContext.capture(senderContext, userInjector(false)));

        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), equalTo(pluginUser));
    }

    @Test
    public void malformedInjectedRolesLetInjectedUserReachOtherNode() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner");
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "job_owner|backend_role");

        ThreadContext receiverContext = sendToOtherNode(TransportIdentityContext.capture(senderContext, userInjector(true)));

        User user = receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        assertThat(user.getName(), equalTo("job_owner"));
        assertThat(receiverContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES), is(nullValue()));
    }

    @Test
    public void reservedInjectedUserNameFailsTheRequest() {
        putPluginSubject();
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "plugin:other|backend_role");

        assertThrows(OpenSearchSecurityException.class, () -> TransportIdentityContext.capture(senderContext, userInjector(true)));
    }

    private void putPluginSubject() {
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, pluginUser);
        senderContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT, pluginUser);
    }

    private UserInjector userInjector(boolean enabled) {
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(senderContext);
        Settings settings = Settings.builder().put(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, enabled).build();
        return new UserInjector(settings, threadPool, mock(AuditLog.class), null);
    }

    private ThreadContext sendToOtherNode(TransportIdentityContext identityContext) {
        final Map<String, String> headers;
        try (ThreadContext.StoredContext ignored = senderContext.stashContext()) {
            identityContext.propagate(senderContext, false);
            headers = Map.copyOf(senderContext.getHeaders());
        }
        ThreadContext receiverContext = new ThreadContext(Settings.EMPTY);
        receiverContext.putHeader(headers);
        TransportIdentityContext.restoreSerializedIdentity(
            receiverContext,
            new TransportAddress(TransportAddress.META_ADDRESS, 9400),
            new UserFactory.Simple(),
            new RemoteClusterIdentityPolicy(false)
        );
        return receiverContext;
    }
}
