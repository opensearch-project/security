/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.securityconf;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.opensearch.common.settings.SecureSetting;
import org.opensearch.common.settings.Setting;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsException;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.settings.SecureString;
import org.opensearch.security.securityconf.impl.v7.ConfigV7;

public final class DynamicConfigSecrets implements AutoCloseable {

    public static final String SETTING_PREFIX = "plugins.security.dynamic_config.secrets.";

    public static final Setting.AffixSetting<SecureString> SETTING = Setting.prefixKeySetting(
        SETTING_PREFIX,
        key -> SecureSetting.secureString(key, null)
    );

    private static final Pattern REFERENCE_PATTERN = Pattern.compile("\\$\\{keystore:([A-Za-z0-9_.-]+)}");

    private Map<String, char[]> secrets;

    public DynamicConfigSecrets(Settings settings) {
        this.secrets = load(settings);
    }

    public synchronized Settings resolve(Settings settings) {
        Settings.Builder resolved = Settings.builder().put(settings);
        settings.keySet().forEach(key -> {
            List<String> values = settings.getAsList(key);
            List<String> resolvedValues = values.stream().map(this::resolve).toList();
            if (values.equals(resolvedValues) == false) {
                if (resolvedValues.size() == 1) {
                    resolved.put(key, resolvedValues.get(0));
                } else {
                    resolved.putList(key, resolvedValues);
                }
            }
        });
        return resolved.build();
    }

    /** No active configuration to rebuild during startup. */
    public void reload(Settings settings) {
        reload(settings, null, () -> {});
    }

    synchronized void reload(Settings settings, ConfigV7 config, Runnable rebuild) {
        Map<String, char[]> replacement = load(settings);
        try {
            // Normal config updates isolate failures to a single domain. An explicit reload must
            // reject incomplete replacements before publishing secrets or rebuilding any model.
            if (config != null) {
                validateReferences(config, replacement);
            }
        } catch (RuntimeException | Error e) {
            clear(replacement);
            throw e;
        }

        Map<String, char[]> previous = secrets;
        secrets = replacement;
        try {
            rebuild.run();
            clear(previous);
        } catch (RuntimeException | Error e) {
            secrets = previous;
            clear(replacement);
            try {
                rebuild.run();
            } catch (RuntimeException | Error rollbackException) {
                e.addSuppressed(rollbackException);
            }
            throw e;
        }
    }

    private static void validateReferences(ConfigV7 config, Map<String, char[]> replacement) {
        for (var domain : config.dynamic.authz.getDomains().values()) {
            if (domain.http_enabled) {
                validate(domain.authorization_backend.configAsJson(), replacement);
            }
        }
        for (var domain : config.dynamic.authc.getDomains().values()) {
            if (domain.http_enabled) {
                validate(domain.authentication_backend.configAsJson(), replacement);
                if (domain.http_authenticator.type != null) {
                    validate(domain.http_authenticator.configAsJson(), replacement);
                }
            }
        }
    }

    private static void validate(String json, Map<String, char[]> replacement) {
        Settings settings = Settings.builder().loadFromSource(json, XContentType.JSON).build();
        settings.keySet().forEach(key -> settings.getAsList(key).forEach(value -> lookup(value, replacement)));
    }

    private String resolve(String value) {
        char[] secret = lookup(value, secrets);
        // Clearing our char[] copies cannot erase immutable strings retained by backends.
        return secret == null ? value : new String(secret);
    }

    private static char[] lookup(String value, Map<String, char[]> secrets) {
        Matcher matcher = REFERENCE_PATTERN.matcher(value);
        if (!matcher.matches()) {
            return null;
        }
        String alias = matcher.group(1);
        char[] secret = secrets.get(alias);
        if (secret == null) {
            throw new SettingsException("Keystore setting [" + SETTING_PREFIX + alias + "] referenced by dynamic configuration is missing");
        }
        return secret;
    }

    private static Map<String, char[]> load(Settings settings) {
        Map<String, char[]> loaded = new HashMap<>();
        try {
            SETTING.getAsMap(settings).forEach((alias, secureString) -> {
                try (secureString) {
                    loaded.put(alias, secureString.getChars().clone());
                }
            });
            return Collections.unmodifiableMap(loaded);
        } catch (RuntimeException | Error e) {
            clear(loaded);
            throw e;
        }
    }

    private static void clear(Map<String, char[]> secrets) {
        secrets.values().forEach(secret -> Arrays.fill(secret, '\0'));
    }

    @Override
    public synchronized void close() {
        clear(secrets);
        secrets = Collections.emptyMap();
    }
}
