/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auth;

import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.StreamSupport;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.node.Node;
import org.opensearch.rule.attribute_extractor.AttributeExtractor;
import org.opensearch.rule.autotagging.Attribute;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class PrincipalExtractorTests {

    private ThreadPool threadPool;

    @Before
    public void setup() {
        threadPool = new ThreadPool(Settings.builder().put(Node.NODE_NAME_SETTING.getKey(), "name").build());
    }

    @After
    public void tearDown() {
        ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS);
    }

    @Test
    public void testGetAttribute() {
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool);
        Attribute attribute = extractor.getAttribute();
        assertEquals(PrincipalAttribute.PRINCIPAL, attribute);
    }

    @Test
    public void testExtractWithNoUser() {
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool);
        assertFalse(extractor.extract().iterator().hasNext());
    }

    @Test
    public void testExtractWithUser() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice||all_access|");
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool);
        Iterable<String> principalIter = extractor.extract();
        List<String> principals = StreamSupport.stream(principalIter.spliterator(), false).toList();
        assertTrue(principals.contains("username|alice"));
        assertTrue(principals.contains("role|all_access"));
        assertEquals(2, principals.size());
    }

    @Test
    public void testExtractIncludesBackendRoles() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice|eng,ops|all_access|");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice").withRoles("eng", "ops"));
        List<String> principals = extract();
        assertEquals(Set.of("username|alice", "role|all_access", "backend_role|eng", "backend_role|ops"), Set.copyOf(principals));
        assertEquals(4, principals.size());
    }

    @Test
    public void testExtractKeepsBackendRoleContainingComma() {
        // The user info string joins backend roles with unescaped commas, so this one only survives because it is
        // read from the User.
        String dn = "cn=eng,ou=groups,dc=example,dc=com";
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice|" + dn + "|all_access|");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice").withRoles(dn));
        List<String> principals = extract();
        assertEquals(Set.of("username|alice", "role|all_access", "backend_role|" + dn), Set.copyOf(principals));
        assertEquals(3, principals.size());
    }

    @Test
    public void testExtractWithUserInfoButNoUserReadsBackendRolesFromUserInfo() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice|eng,ops|all_access|");
        List<String> principals = extract();
        assertEquals(Set.of("username|alice", "role|all_access", "backend_role|eng", "backend_role|ops"), Set.copyOf(principals));
        assertEquals(4, principals.size());
    }

    @Test
    public void testExtractWithInjectedRolesReadsBackendRolesFromUserInfo() {
        // Alerting monitors put the owner in the user info string and inject roles, which sets a User named "plugin".
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice|eng,ops|all_access|");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "plugin|all_access");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("plugin").withSecurityRoles(Set.of("all_access")));
        List<String> principals = extract();
        assertEquals(Set.of("username|alice", "role|all_access", "backend_role|eng", "backend_role|ops"), Set.copyOf(principals));
        assertEquals(4, principals.size());
    }

    @Test
    public void testExtractWithInjectedRolesReadsBackendRolesFromUserInfoEvenWhenNamesMatch() {
        // A monitor owner named "plugin" has the same name as the injected User, which has no backend roles.
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "plugin|eng|all_access|");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_INJECTED_ROLES, "plugin|all_access");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("plugin").withSecurityRoles(Set.of("all_access")));
        assertTrue(extract().contains("backend_role|eng"));
    }

    @Test
    public void testExtractFromUserInfoSplitsDnAndUnescapesPipe() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(
            ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT,
            "alice|cn=admins,ou=groups,a\\|b|all_access|"
        );
        List<String> principals = extract();
        assertEquals(
            Set.of("username|alice", "role|all_access", "backend_role|cn=admins", "backend_role|ou=groups", "backend_role|a|b"),
            Set.copyOf(principals)
        );
    }

    @Test
    public void testExtractWithoutInjectedRolesUsesUserBackendRolesEvenIfUserInfoIsMisparsed() {
        // A username ending in a backslash shifts the user info fields; backend roles must still come from the User.
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "bob\\|eng|all_access|tenant|WRITE");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("bob\\").withRoles("eng"));
        List<String> principals = extract();
        assertTrue(principals.contains("backend_role|eng"));
        assertFalse(principals.contains("backend_role|all_access"));
    }

    @Test
    public void testExtractWithUserWithoutBackendRoles() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice||all_access|");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice"));
        List<String> principals = extract();
        assertEquals(Set.of("username|alice", "role|all_access"), Set.copyOf(principals));
        assertEquals(2, principals.size());
    }

    @Test
    public void testExtractKeepsRoleAndBackendRoleWithSameName() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice|admin|admin|");
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice").withRoles("admin"));
        List<String> principals = extract();
        assertEquals(Set.of("username|alice", "role|admin", "backend_role|admin"), Set.copyOf(principals));
        assertEquals(3, principals.size());
    }

    @Test
    public void testExtractWithUserButNoUserInfoIsEmpty() {
        // Requests that leave the security filter before privilege evaluation have a User but no user info string;
        // they stay untagged rather than matching on backend roles alone.
        threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice").withRoles("eng"));
        assertTrue(extract().isEmpty());
    }

    @Test
    public void testCombinationStyle() {
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool);
        assertEquals(AttributeExtractor.LogicalOperator.OR, extractor.getLogicalOperator());
    }

    private List<String> extract() {
        Iterable<String> principalIter = new PrincipalExtractor(threadPool).extract();
        return StreamSupport.stream(principalIter.spliterator(), false).toList();
    }
}
