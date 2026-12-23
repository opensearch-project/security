/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.Test;

import org.opensearch.common.settings.MockSecureSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsException;
import org.opensearch.security.action.apitokens.ApiTokenRepository;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.authtoken.jwt.OnBehalfOfKeys;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.securityconf.DynamicConfigFactory;
import org.opensearch.security.securityconf.DynamicConfigModel;
import org.opensearch.security.securityconf.DynamicConfigSecrets;
import org.opensearch.security.securityconf.InternalUsersModel;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.ConfigV7;
import org.opensearch.security.securityconf.impl.v7.InternalUserV7;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import org.greenrobot.eventbus.Subscribe;

import static org.awaitility.Awaitility.await;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

public class DynamicConfigReloadTests {
    private final ThreadPool threadPool = mock(ThreadPool.class);
    private final Client client = mock(Client.class);
    private final ConfigurationRepository repository = new ConfigurationRepository(
        "test",
        Settings.EMPTY,
        null,
        threadPool,
        client,
        null,
        null,
        null,
        mock(ConfigurationLoaderSecurity7.class)
    );
    private final DynamicConfigSecrets secrets = new DynamicConfigSecrets(keystore("original"));
    private final DynamicConfigFactory factory = new DynamicConfigFactory(
        repository,
        Settings.EMPTY,
        null,
        client,
        threadPool,
        mock(ClusterInfoHolder.class),
        mock(PasswordHasher.class),
        mock(PasswordVerificationThrottle.class),
        mock(ApiTokenRepository.class),
        OnBehalfOfKeys.NONE,
        secrets
    );
    private DynamicConfigModel active;
    private InternalUsersModel users;

    @After
    public void close() {
        repository.close();
        secrets.close();
    }

    @Subscribe
    public void onModel(DynamicConfigModel model) {
        active = model;
    }

    @Subscribe
    public void onUsers(InternalUsersModel model) {
        users = model;
    }

    private static Settings keystore(String value) {
        MockSecureSettings secure = new MockSecureSettings();
        secure.setString(DynamicConfigSecrets.SETTING_PREFIX + "password", value);
        return Settings.builder().setSecureSettings(secure).build();
    }

    private void publishConfig(String alias) {
        factory.registerDCFListener(this);
        var config = new ConfigV7();
        config.dynamic = new ConfigV7.Dynamic();
        var basic = new ConfigV7.AuthcDomain();
        basic.http_authenticator.type = "basic";
        config.dynamic.authc.getDomains().put("basic", basic);
        var other = new ConfigV7.AuthcDomain();
        other.order = 1;
        other.http_authenticator.type = "basic";
        other.authentication_backend.type = "noop";
        other.authentication_backend.config = Map.of("password", "${keystore:" + alias + "}");
        config.dynamic.authc.getDomains().put("other", other);
        var settings = SecurityDynamicConfiguration.empty(CType.CONFIG);
        settings.putCEntry("config", config);
        repository.notifyConfigurationListeners(ConfigurationMap.of(settings));
    }

    private void publishUser() {
        var update = SecurityDynamicConfiguration.empty(CType.INTERNALUSERS);
        update.putCEntry("new-user", new InternalUserV7());
        repository.notifyConfigurationListeners(ConfigurationMap.of(update));
    }

    @Test
    public void missingAliasOnlySkipsAffectedDomain() {
        publishConfig("missing");
        publishUser();
        assertTrue(users.exists("new-user"));
        assertEquals(1, active.getRestAuthDomains().size());
        assertEquals(0, active.getRestAuthDomains().first().getOrder());
    }

    @Test
    public void incompleteReloadKeepsActiveModelAndSecrets() {
        publishConfig("password");
        assertEquals(2, active.getRestAuthDomains().size());
        var previous = active;
        assertThrows(SettingsException.class, () -> factory.reloadSecrets(Settings.EMPTY));
        assertSame(previous, active);
        var reference = Settings.builder().put("password", "${keystore:password}").build();
        assertEquals("original", secrets.resolve(reference).get("password"));
    }

    @Test
    public void reloadSerializesWithConfigUpdates() throws Exception {
        publishConfig("password");
        var replacement = keystore("replacement");
        var reload = new FutureTask<Void>(() -> factory.reloadSecrets(replacement), null);
        var reference = Settings.builder().put("password", "${keystore:password}").build();
        try (var executor = Executors.newSingleThreadExecutor()) {
            synchronized (repository) {
                // Simulate a config update holding the repository lock. The pending reload
                // must wait here without taking the secrets lock needed by the update.
                Thread thread = Thread.ofPlatform().start(reload);
                await().atMost(10, TimeUnit.SECONDS).until(() -> thread.getState() == Thread.State.BLOCKED);
                var read = executor.submit(() -> secrets.resolve(reference).get("password"));
                assertEquals("original", read.get(10, TimeUnit.SECONDS));
                publishUser();
            }
            reload.get(10, TimeUnit.SECONDS);
        }
        assertTrue(users.exists("new-user"));
        assertEquals("replacement", secrets.resolve(reference).get("password"));
    }
}
