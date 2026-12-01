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

package org.opensearch.security.auth;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportRequest;

import org.mockito.Mockito;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.mock;

public class UserInjectorTest {

    private ThreadPool threadPool;
    private ThreadContext threadContext;
    private UserInjector userInjector;
    private TransportRequest transportRequest;
    private Task task;

    @Before
    public void setup() {
        threadPool = mock(ThreadPool.class);
        Settings settings = Settings.builder().put(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, true).build();
        threadContext = new ThreadContext(settings);
        Mockito.when(threadPool.getThreadContext()).thenReturn(threadContext);
        transportRequest = mock(TransportRequest.class);
        task = mock(Task.class);
        userInjector = new UserInjector(settings, threadPool, mock(AuditLog.class), mock(XFFResolver.class));
    }

    @Test
    public void testReservedUsernameIsRejected() {
        ThreadContext context = threadPool.getThreadContext();
        for (String username : Arrays.asList("plugin:example", "token:example")) {
            try (ThreadContext.StoredContext ignored = context.stashContext()) {
                context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, username + "|role1");
                OpenSearchSecurityException exception = assertThrows(
                    OpenSearchSecurityException.class,
                    () -> userInjector.getInjectedUser()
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
    public void testValidInjectUser() {
        HashSet<String> roles = new HashSet<>();
        roles.addAll(Arrays.asList("role1", "role2"));
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "user|role1,role2");
        UserInjector.Result injectedUser = userInjector.getInjectedUser();
        assertThat("user", is(injectedUser.getUser().getName()));
        assertThat(roles, is(injectedUser.getUser().getRoles()));
    }

    @Test
    public void testValidInjectUserIpV6() {
        HashSet<String> roles = new HashSet<>();
        roles.addAll(Arrays.asList("role1", "role2"));
        threadContext.putTransient(
            ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER,
            "user|role1,role2|2001:db8:3333:4444:5555:6666:7777:8888:9200"
        );
        UserInjector.Result injectedUser = userInjector.getInjectedUser();
        assertThat(injectedUser.getUser().getName(), is("user"));
        assertThat(injectedUser.getTransportAddress().getPort(), is(9200));
        assertThat(injectedUser.getTransportAddress().getAddress(), is("2001:db8:3333:4444:5555:6666:7777:8888"));
    }

    @Test
    public void testValidInjectUserIpV6ShortFormat() {
        HashSet<String> roles = new HashSet<>();
        roles.addAll(Arrays.asList("role1", "role2"));
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "user|role1,role2|2001:db8::1:9200");
        UserInjector.Result injectedUser = userInjector.getInjectedUser();
        assertThat(injectedUser.getUser().getName(), is("user"));
        assertThat(injectedUser.getTransportAddress().getPort(), is(9200));
        assertThat(injectedUser.getTransportAddress().getAddress(), is("2001:db8::1"));
    }

    @Test
    public void testInvalidInjectUserIpV6() {
        HashSet<String> roles = new HashSet<>();
        roles.addAll(Arrays.asList("role1", "role2"));
        threadContext.putTransient(
            ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER,
            "user|role1,role2|2001:db8:3333:5555:6666:7777:8888:9200"
        );
        UserInjector.Result injectedUser = userInjector.getInjectedUser();
        assertNull(injectedUser);
    }

    @Test
    public void testValidInjectUserBracketsIpV6() {
        HashSet<String> roles = new HashSet<>();
        roles.addAll(Arrays.asList("role1", "role2"));
        threadContext.putTransient(
            ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER,
            "user|role1,role2|[2001:db8:3333:4444:5555:6666:7777:8888]:9200"
        );
        UserInjector.Result injectedUser = userInjector.getInjectedUser();
        assertThat(injectedUser.getUser().getName(), is("user"));
        assertThat(injectedUser.getUser().getRoles(), is(roles));
        assertThat(injectedUser.getTransportAddress().getPort(), is(9200));
        assertThat(injectedUser.getTransportAddress().getAddress(), is("2001:db8:3333:4444:5555:6666:7777:8888"));
    }

    @Test
    public void testInvalidInjectUser() {
        HashSet<String> roles = new HashSet<>();
        roles.addAll(Arrays.asList("role1", "role2"));
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "|role1,role2");
        UserInjector.Result injectedUser = userInjector.getInjectedUser();
        assertNull(injectedUser);
    }

    @Test
    public void testEmptyInjectUserHeader() {
        UserInjector.Result injectedUser = userInjector.getInjectedUser();
        assertNull(injectedUser);
    }

    @Test
    public void testMapFromArray() {
        Map<String, String> map = userInjector.mapFromArray((String) null);
        assertNull(map);

        map = userInjector.mapFromArray("key");
        assertNull(map);

        map = userInjector.mapFromArray("key", "value", "otherkey");
        assertNull(map);

        map = userInjector.mapFromArray("key", "value");
        assertNotNull(map);
        assertThat(map.size(), is(1));
        assertThat(map.get("key"), is("value"));

        map = userInjector.mapFromArray("key", "value", "key", "value");
        assertNotNull(map);
        assertThat(map.size(), is(1));
        assertThat(map.get("key"), is("value"));

        map = userInjector.mapFromArray("key1", "value1", "key2", "value2");
        assertNotNull(map);
        assertThat(map.size(), is(2));
        assertThat(map.get("key1"), is("value1"));
        assertThat(map.get("key2"), is("value2"));

    }

}
