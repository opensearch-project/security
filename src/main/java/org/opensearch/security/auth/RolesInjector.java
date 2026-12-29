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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.common.collect.ImmutableSet;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.identity.SecurePluginSubject;
import org.opensearch.security.privileges.RoleMapper;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

/**
 * This is used to inject opendistro-roles into the request when there is no user involved, like periodic plugin
 * background jobs. The roles injection is done using thread-context at transport layer only. You can't inject
 * roles using REST api. Using this we can enforce fine-grained-access-control for the transport layer calls plugins make.
 *
 * Format for the injected string: user_name|role_1,role_2
 * User name identifies the simulated user and must not use a reserved prefix. Roles are opendistro-roles.
 */
final public class RolesInjector {
    private static final Logger log = LogManager.getLogger(RolesInjector.class);
    private final AuditLog auditLog;

    public RolesInjector(AuditLog auditLog) {
        this.auditLog = auditLog;
    }

    /**
     * Makes the injected user and roles the user of the request, by the rule of {@link #applyInjectedUser}. The caller
     * must restore the context that it stored before, as {@code SecurityFilter.apply} does.
     *
     * @param threadPool the thread pool whose context holds the injected values
     * @return the injected roles, or null if none are injected or the value is malformed
     */
    public Set<String> injectUserAndRoles(final ThreadPool threadPool) {
        final ThreadContext threadContext = threadPool.getThreadContext();
        final User user = parseInjectedUser(threadContext);
        if (user == null) {
            return null;
        }
        applyInjectedUser(threadContext, user);
        if (threadContext.getPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER) == null) {
            threadContext.putPersistent(ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER, user);
        }
        return user.getSecurityRoles();
    }

    /**
     * Reads the user and roles injected into the thread context.
     *
     * @param threadContext the thread context of the request
     * @return the injected user with its roles as security roles, or null if none are injected or the value is malformed
     * @throws OpenSearchSecurityException if the injected user name has a reserved prefix
     */
    public static User parseInjectedUser(final ThreadContext threadContext) {
        final String injectedUserAndRoles = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES);
        if (injectedUserAndRoles == null) {
            return null;
        }
        log.debug("Injected roles: {}", injectedUserAndRoles);

        String[] strs = injectedUserAndRoles.split("\\|");
        if (strs.length == 0) {
            log.error(
                "Roles injected string malformed, could not extract parts. User string was '{}.'" + " Roles injection failed.",
                injectedUserAndRoles
            );
            return null;
        }

        if (StringUtils.isEmpty(StringUtils.trim(strs[0]))) {
            log.error("Username must be provided, injected string was '{}.' Roles injection failed.", injectedUserAndRoles);
            return null;
        }

        if (strs.length < 2 || StringUtils.isEmpty(StringUtils.trim(strs[0]))) {
            log.error("Roles must be provided, injected string was '{}.' Roles injection failed.", injectedUserAndRoles);
            return null;
        }
        if (User.hasReservedPrefix(strs[0])) {
            throw new OpenSearchSecurityException(
                "Cannot inject a user with a reserved username prefix '" + User.getReservedPrefix(strs[0]) + "'",
                RestStatus.FORBIDDEN
            );
        }
        Set<String> roles = ImmutableSet.copyOf(strs[1].split(","));

        Map<String, String> customAttributes = threadContext.getTransient(
            ConfigConstants.OPENDISTRO_SECURITY_INJECTED_USER_CUSTOM_ATTRIBUTES
        );

        return new User(strs[0]).withSecurityRoles(roles).withAttributes(customAttributes);
    }

    /**
     * Makes an injected user the user of the request if no user is set yet or if the user set is the plugin subject's.
     * A plugin can always run a block as the injected user after it stashes its context, so this gives the plugin no
     * access that it does not already have. Any other user that is already set stays the user of the request.
     * <p>
     * The plugin subject's user is removed from the current thread context only. The caller must restore the context
     * that it stored before, as {@code SecurityFilter.apply} does when the request is sent on.
     *
     * @param threadContext the thread context of the request
     * @param injectedUser the user that the injected values describe
     * @return true if the injected user is now the user of the request
     */
    static boolean applyInjectedUser(final ThreadContext threadContext, final User injectedUser) {
        final User current = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        if (current != null) {
            if (!SecurePluginSubject.isPluginSubject(threadContext, current)) {
                return false;
            }
            // A transient cannot be overwritten, so start from the current context without the plugin subject's user
            // and without its user info, which the filter builds again for the injected user
            threadContext.newStoredContext(
                true,
                List.of(ConfigConstants.OPENDISTRO_SECURITY_USER, ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT)
            );
        }
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, injectedUser);
        return true;
    }

    /**
     * For users injected by this class, no role mapping shall be performed. This RoleMapper checks whether there
     * is an injected user (by header) and skips default role mapping (realized by the delegate) if so.
     */
    public static class InjectedRoleMapper implements RoleMapper {

        private final ThreadContext threadContext;
        private final RoleMapper defaultRoleMapper;

        public InjectedRoleMapper(RoleMapper defaultRoleMapper, ThreadContext threadContext) {
            this.threadContext = threadContext;
            this.defaultRoleMapper = defaultRoleMapper;
        }

        @Override
        public ImmutableSet<String> map(User user, TransportAddress caller) {
            ImmutableSet<String> mappedRoles;

            if (threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES) != null) {
                // Just return the security roles, like they were initialized in the injectUserAndRoles() method above
                mappedRoles = user.getSecurityRoles();
            } else {
                // No injected user => use default role mapping
                mappedRoles = defaultRoleMapper.map(user, caller);
            }

            String injectedRolesValidationString = threadContext.getTransient(
                ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES_VALIDATION
            );
            if (injectedRolesValidationString != null) {
                // Moved from
                // https://github.com/opensearch-project/security/blob/d29095f26dba1a26308c69b608dc926bd40c0f52/src/main/java/org/opensearch/security/privileges/PrivilegesEvaluator.java#L406
                // See also https://github.com/opensearch-project/security/pull/1367
                HashSet<String> injectedRolesValidationSet = new HashSet<>(Arrays.asList(injectedRolesValidationString.split(",")));
                if (!mappedRoles.containsAll(injectedRolesValidationSet)) {
                    throw new OpenSearchSecurityException(
                        String.format("No mapping for %s on roles %s", user, injectedRolesValidationSet),
                        RestStatus.FORBIDDEN
                    );
                }
                mappedRoles = ImmutableSet.copyOf(injectedRolesValidationSet);
            }

            return mappedRoles;
        }
    }
}
