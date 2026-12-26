/*
 * SPDX-License-Identifier: Apache-2.0
 *   Copyright OpenSearch Contributors
 *
 *   Licensed under the Apache License, Version 2.0 (the "License").
 *   You may not use this file except in compliance with the License.
 *   A copy of the License is located at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   or in the "license" file accompanying this file. This file is distributed
 *   on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 *   express or implied. See the License for the specific language governing
 *   permissions and limitations under the License.
 */

package org.opensearch.security.auth;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.node.Node;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.opensearch.security.support.ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.mock;

public class RolesInjectorTest {

    private static final String PLUGIN_USER_NAME = "plugin:org.opensearch.security.test.JobPlugin";

    private AuditLog auditLog;

    private ThreadPool threadPool;

    @Before
    public void setup() {
        auditLog = mock(AuditLog.class);
        threadPool = new ThreadPool(Settings.builder().put(Node.NODE_NAME_SETTING.getKey(), "name").build());
    }

    @Test
    public void testReservedUsernameIsRejected() {
        ThreadContext context = threadPool.getThreadContext();
        for (String username : Arrays.asList("plugin:example", "token:example")) {
            try (ThreadContext.StoredContext ignored = context.stashContext()) {
                context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, username + "|role1");
                OpenSearchSecurityException exception = assertThrows(
                    OpenSearchSecurityException.class,
                    () -> new RolesInjector(auditLog).injectUserAndRoles(threadPool)
                );
                assertEquals(RestStatus.FORBIDDEN, exception.status());
                String prefix = username.substring(0, username.indexOf(':') + 1);
                assertEquals("Cannot inject a user with a reserved username prefix '" + prefix + "'", exception.getMessage());
                assertNull(context.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER));
                assertNull(context.getPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER));
            }
        }
    }

    @Test
    public void testNotInjected() {

        RolesInjector rolesInjector = new RolesInjector(auditLog);
        Set<String> roles = rolesInjector.injectUserAndRoles(threadPool);
        assertThat(roles, is(nullValue()));
        User user = threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        assertThat(user, is(nullValue()));
    }

    @Test
    public void testInjected() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(OPENDISTRO_SECURITY_INJECTED_ROLES, "user1|role_1,role_2");

        RolesInjector rolesInjector = new RolesInjector(auditLog);
        Set<String> roles = rolesInjector.injectUserAndRoles(threadPool);

        User user = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        assertThat(user.getName(), is("user1"));
        assertThat(user.getRoles().size(), is(0));
        assertThat(roles.size(), is(2));
        assertThat(roles.contains("role_1"), is(true));
        assertThat(roles.contains("role_2"), is(true));
    }

    @Test
    public void testCorruptedInjection() {
        List<String> corruptedStrs = Arrays.asList("invalid", "role_1,role_2", " | ", "  ", "|");

        corruptedStrs.forEach(name -> {
            ThreadContext threadContext = threadPool.getThreadContext();
            threadContext.putTransient(OPENDISTRO_SECURITY_INJECTED_ROLES, name);

            RolesInjector rolesInjector = new RolesInjector(auditLog);
            Set<String> roles = rolesInjector.injectUserAndRoles(threadPool);

            assertThat(roles, is(nullValue()));
            User user = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
            assertThat(user, is(nullValue()));
            threadPool.getThreadContext().stashContext(); // to remove transient headers
        });
    }

    @Test
    public void testInjectedReplacesPluginUser() {
        ThreadContext threadContext = threadPool.getThreadContext();
        User pluginUser = new User(PLUGIN_USER_NAME);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            putPluginSubject(threadContext, pluginUser);
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, pluginUser.getName() + "|||");
            threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, pluginUser);
            threadContext.putTransient(OPENDISTRO_SECURITY_INJECTED_ROLES, "user1|role_1");

            Set<String> roles = new RolesInjector(auditLog).injectUserAndRoles(threadPool);

            User user = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
            assertThat(user.getName(), is("user1"));
            assertThat(user.getSecurityRoles(), is(Set.of("role_1")));
            assertThat(roles, is(Set.of("role_1")));
            assertNull(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT));
            // A persistent header cannot be replaced, so the authenticated user stays the one the request started with
            assertThat(threadContext.getPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER), is(pluginUser));
        }
    }

    @Test
    public void testInjectedOverPluginSubjectSetsAuthenticatedUserWhenNoneIsSet() {
        ThreadContext threadContext = threadPool.getThreadContext();
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            putPluginSubject(threadContext, new User(PLUGIN_USER_NAME));
            threadContext.putTransient(OPENDISTRO_SECURITY_INJECTED_ROLES, "user1|role_1");

            new RolesInjector(auditLog).injectUserAndRoles(threadPool);

            User authenticatedUser = (User) threadContext.getPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER);
            assertThat(authenticatedUser.getName(), is("user1"));
        }
    }

    @Test
    public void testInjectedKeepsUserThatIsNotPluginSubject() {
        ThreadContext threadContext = threadPool.getThreadContext();
        for (User user : Arrays.asList(new User("rest_user"), new User(PLUGIN_USER_NAME))) {
            try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
                // A user with the name of a plugin subject that the plugin subject did not set is not the plugin subject
                threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, user);
                threadContext.putTransient(OPENDISTRO_SECURITY_INJECTED_ROLES, "user1|role_1");

                new RolesInjector(auditLog).injectUserAndRoles(threadPool);

                assertThat(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), is(user));
            }
        }
    }

    @Test
    public void testCorruptedInjectionKeepsPluginUser() {
        ThreadContext threadContext = threadPool.getThreadContext();
        User pluginUser = new User(PLUGIN_USER_NAME);
        for (String injected : Arrays.asList("invalid", "|role_1")) {
            try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
                putPluginSubject(threadContext, pluginUser);
                threadContext.putTransient(OPENDISTRO_SECURITY_INJECTED_ROLES, injected);

                assertThat(new RolesInjector(auditLog).injectUserAndRoles(threadPool), is(nullValue()));

                assertThat(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), is(pluginUser));
            }
        }
    }

    @Test
    public void testReservedUsernameKeepsPluginUser() {
        ThreadContext threadContext = threadPool.getThreadContext();
        User pluginUser = new User(PLUGIN_USER_NAME);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            putPluginSubject(threadContext, pluginUser);
            threadContext.putTransient(OPENDISTRO_SECURITY_INJECTED_ROLES, "plugin:other|role_1");

            OpenSearchSecurityException exception = assertThrows(
                OpenSearchSecurityException.class,
                () -> new RolesInjector(auditLog).injectUserAndRoles(threadPool)
            );

            assertEquals(RestStatus.FORBIDDEN, exception.status());
            assertThat(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), is(pluginUser));
        }
    }

    private static void putPluginSubject(ThreadContext threadContext, User pluginUser) {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, pluginUser);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT, pluginUser);
    }
}
