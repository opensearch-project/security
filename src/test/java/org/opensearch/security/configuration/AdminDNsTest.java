/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file to be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AdminDNsTest {

    @Test
    public void testPlainUsernamesDoNotMatchAdminDN() {
        AdminDNs admins = new AdminDNs(Settings.builder().putList(ConfigConstants.SECURITY_AUTHCZ_ADMIN_DN, "CN=admin").build());

        assertFalse(admins.isAdminDN(null));
        assertFalse(admins.isAdminDN("admin"));
        assertFalse(admins.isAdminDN("admin@example.org"));
        assertFalse(admins.isAdmin(new User("admin")));
    }

    @Test
    public void testEmptyDNOnlyMatchesWhenConfigured() {
        assertFalse(new AdminDNs(Settings.EMPTY).isAdminDN(""));
        AdminDNs admins = new AdminDNs(Settings.builder().putList(ConfigConstants.SECURITY_AUTHCZ_ADMIN_DN, "").build());

        assertTrue(admins.isAdminDN(""));
        assertFalse(admins.isAdminDN(" "));
    }

    @Test
    public void testAdminDNUsesLdapNameEquality() {
        AdminDNs admins = new AdminDNs(Settings.builder().putList(ConfigConstants.SECURITY_AUTHCZ_ADMIN_DN, "CN=Doe\\, Jo,OU=IT").build());

        assertTrue(admins.isAdminDN("cn=Doe\\, Jo, ou=IT"));
        assertFalse(admins.isAdminDN("CN=Doe\\, Jo,OU=Other"));
        assertFalse(admins.isAdminDN("CN=Doe\\, Jo,OU"));
    }

    @Test
    public void testConfiguredPlainAdminRequiresInjectedUser() {
        Settings settings = Settings.builder()
            .put(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, true)
            .put(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_ADMIN_USER_ENABLED, true)
            .putList(ConfigConstants.SECURITY_AUTHCZ_ADMIN_DN, "operator")
            .build();
        AdminDNs admins = new AdminDNs(settings);

        assertFalse(admins.isAdminDN("operator"));
        assertFalse(admins.isAdmin(new User("operator")));
        assertTrue(admins.isAdmin(new User("operator", ImmutableSet.of(), ImmutableSet.of(), null, ImmutableMap.of(), true)));
        assertFalse(admins.isAdmin(new User("other", ImmutableSet.of(), ImmutableSet.of(), null, ImmutableMap.of(), true)));
    }
}
