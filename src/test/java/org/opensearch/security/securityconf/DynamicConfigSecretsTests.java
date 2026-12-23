/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.securityconf;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

import org.opensearch.common.settings.MockSecureSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsException;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.security.securityconf.impl.v7.ConfigV7;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

public class DynamicConfigSecretsTests {

    @Test
    public void testResolvesExactKeystoreReference() {
        try (DynamicConfigSecrets secrets = new DynamicConfigSecrets(secureSettings("ldap.password", "secret"))) {
            Settings resolved = secrets.resolve(
                Settings.builder().put("password", "${keystore:ldap.password}").put("username", "plain-value").build()
            );

            assertThat(resolved.get("password"), is("secret"));
            assertThat(resolved.get("username"), is("plain-value"));
        }
    }

    @Test
    public void testPreservesStructuredSettingsWhenNoSecretIsReferenced() {
        Settings dynamicSettings = Settings.builder()
            .loadFromSource("{\"signing_key\":[\"first\",\"second\"],\"nested\":{\"enabled\":true}}", XContentType.JSON)
            .build();

        try (DynamicConfigSecrets secrets = new DynamicConfigSecrets(Settings.EMPTY)) {
            Settings resolved = secrets.resolve(dynamicSettings);

            assertThat(resolved.getAsList("signing_key"), is(dynamicSettings.getAsList("signing_key")));
            assertThat(resolved.get("nested.enabled"), is(dynamicSettings.get("nested.enabled")));
        }
    }

    @Test
    public void testResolvesKeystoreReferencesInLists() {
        Settings dynamicSettings = Settings.builder()
            .loadFromSource("{\"signing_key\":[\"${keystore:jwt.primary}\",\"second\"]}", XContentType.JSON)
            .build();

        try (DynamicConfigSecrets secrets = new DynamicConfigSecrets(secureSettings("jwt.primary", "first"))) {
            Settings resolved = secrets.resolve(dynamicSettings);

            assertThat(resolved.getAsList("signing_key"), is(List.of("first", "second")));
        }
    }

    @Test
    public void testDoesNotInterpolatePartialReference() {
        try (DynamicConfigSecrets secrets = new DynamicConfigSecrets(secureSettings("ldap.password", "secret"))) {
            Settings resolved = secrets.resolve(Settings.builder().put("password", "prefix-${keystore:ldap.password}").build());

            assertThat(resolved.get("password"), is("prefix-${keystore:ldap.password}"));
        }
    }

    @Test
    public void testMissingReferenceFailsResolution() {
        try (DynamicConfigSecrets secrets = new DynamicConfigSecrets(Settings.EMPTY)) {
            SettingsException exception = assertThrows(
                SettingsException.class,
                () -> secrets.resolve(Settings.builder().put("password", "${keystore:ldap.password}").build())
            );

            assertThat(
                exception.getMessage(),
                is(
                    "Keystore setting [plugins.security.dynamic_config.secrets.ldap.password] referenced by dynamic configuration is missing"
                )
            );
        }
    }

    @Test
    public void testReloadChecksEnabledAuthorizersAndHttpAuthenticatorsBeforeRebuilding() {
        var config = new ConfigV7();
        config.dynamic = new ConfigV7.Dynamic();
        var authz = new ConfigV7.AuthzDomain();
        authz.authorization_backend.config = Map.of("password", "${keystore:ldap.password}");
        config.dynamic.authz.getDomains().put("ldap", authz);
        var authc = new ConfigV7.AuthcDomain();
        authc.http_authenticator.type = "jwt";
        authc.http_authenticator.config = Map.of("signing_key", List.of("first", "${keystore:jwt.key}"));
        config.dynamic.authc.getDomains().put("jwt", authc);

        try (var secrets = new DynamicConfigSecrets(Settings.EMPTY)) {
            var rebuilds = new AtomicInteger();
            assertThrows(
                SettingsException.class,
                () -> secrets.reload(secureSettings("jwt.key", "key"), config, rebuilds::incrementAndGet)
            );
            assertThrows(
                SettingsException.class,
                () -> secrets.reload(secureSettings("ldap.password", "password"), config, rebuilds::incrementAndGet)
            );
            assertThat(rebuilds.get(), is(0));

            authz.http_enabled = false;
            secrets.reload(secureSettings("jwt.key", "key"), config, rebuilds::incrementAndGet);
            assertThat(rebuilds.get(), is(1));
        }
    }

    @Test
    public void testReloadRollsBackWhenRebuildFails() {
        try (DynamicConfigSecrets secrets = new DynamicConfigSecrets(secureSettings("ldap.password", "old-secret"))) {
            AtomicInteger rebuildCount = new AtomicInteger();

            assertThrows(IllegalStateException.class, () -> secrets.reload(secureSettings("ldap.password", "new-secret"), null, () -> {
                if (rebuildCount.incrementAndGet() == 1) {
                    assertResolvedPassword(secrets, "new-secret");
                    throw new IllegalStateException("rebuild failed");
                }
                assertResolvedPassword(secrets, "old-secret");
            }));

            assertThat(rebuildCount.get(), is(2));
            assertResolvedPassword(secrets, "old-secret");
        }
    }

    @Test
    public void testReloadReplacesSecrets() {
        try (DynamicConfigSecrets secrets = new DynamicConfigSecrets(secureSettings("ldap.password", "old-secret"))) {
            secrets.reload(secureSettings("ldap.password", "new-secret"), null, () -> assertResolvedPassword(secrets, "new-secret"));

            assertResolvedPassword(secrets, "new-secret");
        }
    }

    private static void assertResolvedPassword(DynamicConfigSecrets secrets, String expected) {
        Settings resolved = secrets.resolve(Settings.builder().put("password", "${keystore:ldap.password}").build());
        assertThat(resolved.get("password"), is(expected));
    }

    private static Settings secureSettings(String alias, String value) {
        MockSecureSettings secureSettings = new MockSecureSettings();
        secureSettings.setString(DynamicConfigSecrets.SETTING_PREFIX + alias, value);
        return Settings.builder().setSecureSettings(secureSettings).build();
    }
}
