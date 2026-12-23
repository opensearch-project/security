/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.filter;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import com.google.common.collect.ImmutableSet;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.support.ActionFilterChain;
import org.opensearch.action.support.ActionRequestMetadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.CompatConfig;
import org.opensearch.security.configuration.DlsFlsRequestValve;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.privileges.PrivilegesConfiguration;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluator;
import org.opensearch.security.privileges.PrivilegesEvaluatorResponse;
import org.opensearch.security.privileges.ResourceAccessEvaluator;
import org.opensearch.security.privileges.TenantPrivileges;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests which user {@link SecurityFilter} evaluates when injected values arrive while a user is already on the thread.
 */
public class SecurityFilterInjectedUserTest {

    private static final String ACTION = "indices:data/read/search";
    private static final User PLUGIN_USER = new User("plugin:org.opensearch.security.test.JobPlugin");
    private static final String PLUGIN_USER_INFO = PLUGIN_USER.getName() + "|||";

    private final List<String> evaluatedUsers = new ArrayList<>();
    private final List<String> usersInAction = new ArrayList<>();
    private final List<String> userInfosInAction = new ArrayList<>();
    private final List<String> usersInListener = new ArrayList<>();

    private ThreadPool threadPool;
    private ThreadContext threadContext;
    private ThreadContext.StoredContext testContext;

    @Before
    public void setUp() {
        threadPool = new ThreadPool(Settings.builder().put("node.name", "mock").build());
        threadContext = threadPool.getThreadContext();
        testContext = threadContext.stashContext();
    }

    @After
    public void tearDown() {
        testContext.close();
        ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS);
    }

    @Test
    public void injectedRolesReplacePluginUserForRequestOnly() {
        putPluginUser();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner|job_owner_role");

        apply(Settings.EMPTY);

        assertThat(evaluatedUsers, contains("job_owner"));
        assertThat(usersInAction, contains("job_owner"));
        assertThat(userInfosInAction.get(0), startsWith("job_owner|"));
        assertThat(usersInListener, contains(PLUGIN_USER.getName()));
        assertCallerContextUnchanged();
    }

    @Test
    public void failureOfReplacedRequestRunsInCallerContext() {
        putPluginUser();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner|job_owner_role");

        apply(Settings.EMPTY, Completion.FAILURE);

        assertThat(usersInAction, contains("job_owner"));
        assertThat(usersInListener, contains(PLUGIN_USER.getName()));
        assertCallerContextUnchanged();
    }

    @Test
    public void responseOnOtherThreadRunsInCallerContext() {
        putPluginUser();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner|job_owner_role");

        apply(Settings.EMPTY, Completion.RESPONSE_ON_OTHER_THREAD);

        assertThat(usersInAction, contains("job_owner"));
        assertThat(usersInListener, contains(PLUGIN_USER.getName()));
        assertCallerContextUnchanged();
    }

    @Test
    public void injectedRolesKeepPluginNamedUserThatPluginSubjectDidNotSet() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User(PLUGIN_USER.getName()));
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, PLUGIN_USER_INFO);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner|job_owner_role");

        apply(Settings.EMPTY);

        assertThat(evaluatedUsers, contains(PLUGIN_USER.getName()));
        assertThat(usersInAction, contains(PLUGIN_USER.getName()));
    }

    @Test
    public void injectedUserReplacesPluginUserWhenUserInjectionIsEnabled() {
        putPluginUser();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "job_owner|backend_role");

        apply(Settings.builder().put(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, true).build());

        assertThat(evaluatedUsers, contains("job_owner"));
        assertThat(usersInAction, contains("job_owner"));
        assertThat(usersInListener, contains(PLUGIN_USER.getName()));
        assertCallerContextUnchanged();
    }

    @Test
    public void injectedUserKeepsPluginUserWhenUserInjectionIsDisabled() {
        putPluginUser();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER, "job_owner|backend_role");

        apply(Settings.EMPTY);

        assertThat(evaluatedUsers, contains(PLUGIN_USER.getName()));
        assertCallerContextUnchanged();
    }

    @Test
    public void malformedInjectedRolesKeepPluginUser() {
        putPluginUser();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner");

        apply(Settings.EMPTY);

        assertThat(evaluatedUsers, contains(PLUGIN_USER.getName()));
        assertThat(usersInAction, contains(PLUGIN_USER.getName()));
        assertCallerContextUnchanged();
    }

    @Test
    public void injectedRolesKeepUserThatIsNotPluginSubject() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("rest_user"));
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "rest_user|||");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner|job_owner_role");

        apply(Settings.EMPTY);

        assertThat(evaluatedUsers, contains("rest_user"));
        assertThat(usersInAction, contains("rest_user"));
        assertThat(usersInListener, contains("rest_user"));
    }

    @Test
    public void injectedRolesSetUserWhenNoUserIsSet() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "job_owner|job_owner_role");

        apply(Settings.EMPTY);

        assertThat(evaluatedUsers, contains("job_owner"));
        assertThat(usersInAction, contains("job_owner"));
    }

    private void putPluginUser() {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, PLUGIN_USER);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT, PLUGIN_USER);
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, PLUGIN_USER_INFO);
    }

    private void assertCallerContextUnchanged() {
        assertThat(threadContext.<User>getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER), equalTo(PLUGIN_USER));
        assertThat(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT), equalTo(PLUGIN_USER_INFO));
        assertThat(threadContext.getPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER), nullValue());
    }

    private void apply(Settings settings) {
        apply(settings, Completion.RESPONSE);
    }

    @SuppressWarnings("unchecked")
    private void apply(Settings settings, Completion completion) {
        final PrivilegesEvaluator evaluator = mock(PrivilegesEvaluator.class);
        when(evaluator.createContext(any(), any(), any(), any(), any())).thenAnswer(invocation -> {
            User user = invocation.getArgument(0);
            evaluatedUsers.add(user.getName());
            PrivilegesEvaluationContext context = mock(PrivilegesEvaluationContext.class);
            when(context.getUser()).thenReturn(user);
            when(context.getMappedRoles()).thenReturn(ImmutableSet.of());
            return context;
        });
        when(evaluator.evaluate(any())).thenReturn(PrivilegesEvaluatorResponse.ok());
        final PrivilegesConfiguration privilegesConfiguration = mock(PrivilegesConfiguration.class);
        when(privilegesConfiguration.privilegesEvaluator()).thenReturn(evaluator);
        when(privilegesConfiguration.tenantPrivileges()).thenReturn(mock(TenantPrivileges.class));
        final DlsFlsRequestValve dlsFlsValve = mock(DlsFlsRequestValve.class);
        when(dlsFlsValve.invoke(any(), any())).thenReturn(true);

        final ActionFilterChain<ActionRequest, ActionResponse> chain = (task, action, request, listener) -> {
            usersInAction.add(threadContext.<User>getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER).getName());
            userInfosInAction.add(threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT));
            completion.complete(threadPool, listener);
        };
        final CountDownLatch answered = new CountDownLatch(1);
        final ActionListener<ActionResponse> listener = ActionListener.wrap(response -> {
            usersInListener.add(threadContext.<User>getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER).getName());
            answered.countDown();
        }, e -> {
            usersInListener.add(threadContext.<User>getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER).getName());
            answered.countDown();
        });

        new SecurityFilter(
            settings,
            privilegesConfiguration,
            mock(AdminDNs.class),
            dlsFlsValve,
            mock(AuditLog.class),
            threadPool,
            mock(ClusterService.class),
            mock(CompatConfig.class),
            mock(XFFResolver.class),
            mock(ResourceAccessEvaluator.class)
        ).apply(null, ACTION, mock(ActionRequest.class), ActionRequestMetadata.empty(), listener, chain);
        try {
            assertThat(answered.await(10, TimeUnit.SECONDS), equalTo(true));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    /**
     * How the action answers the listener.
     */
    private enum Completion {
        RESPONSE {
            @Override
            void complete(ThreadPool threadPool, ActionListener<ActionResponse> listener) {
                listener.onResponse(mock(ActionResponse.class));
            }
        },
        FAILURE {
            @Override
            void complete(ThreadPool threadPool, ActionListener<ActionResponse> listener) {
                listener.onFailure(new IllegalStateException("action failed"));
            }
        },
        RESPONSE_ON_OTHER_THREAD {
            @Override
            void complete(ThreadPool threadPool, ActionListener<ActionResponse> listener) {
                // The generic pool keeps the action's context for the task, as an action that forks does
                threadPool.generic().execute(() -> listener.onResponse(mock(ActionResponse.class)));
            }
        };

        abstract void complete(ThreadPool threadPool, ActionListener<ActionResponse> listener);
    }
}
