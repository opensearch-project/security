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

package org.opensearch.security.auditlog.config;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import com.google.common.collect.ImmutableSet;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.auditlog.config.AuditConfig.Filter.FilterEntries;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.support.WildcardMatcher;

import tools.jackson.databind.InjectableValues;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.opensearch.security.auditlog.impl.AuditCategory.AUTHENTICATED;
import static org.opensearch.security.auditlog.impl.AuditCategory.BAD_HEADERS;
import static org.opensearch.security.auditlog.impl.AuditCategory.FAILED_LOGIN;
import static org.opensearch.security.auditlog.impl.AuditCategory.GRANTED_PRIVILEGES;
import static org.opensearch.security.auditlog.impl.AuditCategory.MISSING_PRIVILEGES;
import static org.opensearch.security.auditlog.impl.AuditCategory.SSL_EXCEPTION;
import static org.opensearch.security.test.SingleClusterTest.PROJECT_ROOT_RELATIVE_PATH;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

public class AuditConfigFilterTest {

    @Test
    public void testSampleConfigEnablesRestAndTransportByDefault() throws Exception {
        final String yaml = Files.readString(Path.of(PROJECT_ROOT_RELATIVE_PATH, "config", "audit.yml"));
        final var mapper = DefaultObjectMapper.yamlMapper()
            .rebuild()
            .injectableValues(new InjectableValues.Std().addValue(Settings.class, Settings.EMPTY))
            .build();
        final AuditConfig config = mapper.treeToValue(mapper.readTree(yaml).required("config"), AuditConfig.class);
        assertTrue(config.isEnabled());
        assertTrue(config.getFilter().isRestApiAuditEnabled());
        assertTrue(config.getFilter().isTransportApiAuditEnabled());
        assertTrue(config.getFilter().shouldLogRequestBody());
        assertTrue(config.getFilter().shouldResolveIndices());
        assertFalse(config.getFilter().shouldResolveBulkRequests());
        assertTrue(config.getFilter().shouldExcludeSensitiveHeaders());
        assertSame(WildcardMatcher.NONE, config.getFilter().getIgnoredAuditRequestsMatcher());
        assertFalse(config.getFilter().isQueryCompletedEnabled());
    }

    @Test
    public void testFromMapWithoutKeysUsesDefaults() {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(Collections.emptyMap());
        assertTrue(filter.isRestApiAuditEnabled());
        assertTrue(filter.isTransportApiAuditEnabled());
        assertTrue(filter.shouldLogRequestBody());
        assertTrue(filter.shouldResolveIndices());
        assertFalse(filter.shouldResolveBulkRequests());
        assertTrue(filter.shouldExcludeSensitiveHeaders());
        assertSame(WildcardMatcher.NONE, filter.getIgnoredAuditRequestsMatcher());
        assertFalse(filter.isQueryCompletedEnabled());
    }

    @Test
    public void testEnableQueryCompletedFromSettings() {
        assertFalse(AuditConfig.Filter.from(Settings.EMPTY).isQueryCompletedEnabled());
        final Settings settings = Settings.builder().put(SecuritySettings.AUDIT_ENABLE_QUERY_COMPLETED.getKey(), true).build();
        assertTrue(AuditConfig.Filter.from(settings).isQueryCompletedEnabled());
    }

    @Test
    public void testEnableQueryCompletedIsReadAndSerializedOnlyWhenTrue() {
        final AuditConfig.Filter enabled = AuditConfig.Filter.from(Map.of("enable_query_completed", true));
        assertTrue(enabled.isQueryCompletedEnabled());
        assertThat(DefaultObjectMapper.writeValueAsString(enabled, false), containsString("\"enable_query_completed\":true"));

        final AuditConfig.Filter disabled = AuditConfig.Filter.from(Map.of("enable_query_completed", false));
        assertFalse(disabled.isQueryCompletedEnabled());
        assertThat(DefaultObjectMapper.writeValueAsString(disabled, false), not(containsString("enable_query_completed")));
    }

    @Test
    public void testDefault() {
        // arrange
        final WildcardMatcher defaultIgnoredUserMatcher = WildcardMatcher.from("kibanaserver");
        final EnumSet<AuditCategory> defaultDisabledCategories = EnumSet.of(
            AUTHENTICATED,
            GRANTED_PRIVILEGES,
            AuditCategory.CLUSTER_SETTINGS_CHANGED,
            AuditCategory.INDEX_SETTINGS_CHANGED,
            AuditCategory.RESOURCE_ACCESS_GRANTED,
            AuditCategory.RESOURCE_ACCESS_DENIED,
            AuditCategory.RESOURCE_SHARING_CHANGED
        );
        // act
        final AuditConfig.Filter auditConfigFilter = AuditConfig.Filter.from(Settings.EMPTY);
        // assert
        assertTrue(auditConfigFilter.isRestApiAuditEnabled());
        assertTrue(auditConfigFilter.isTransportApiAuditEnabled());
        assertTrue(auditConfigFilter.shouldLogRequestBody());
        assertTrue(auditConfigFilter.shouldResolveIndices());
        assertFalse(auditConfigFilter.shouldResolveBulkRequests());
        assertTrue(auditConfigFilter.shouldExcludeSensitiveHeaders());
        assertSame(WildcardMatcher.NONE, auditConfigFilter.getIgnoredAuditRequestsMatcher());
        assertThat(auditConfigFilter.getIgnoredAuditUsersMatcher(), is(defaultIgnoredUserMatcher));
        assertSame(WildcardMatcher.NONE, auditConfigFilter.getIgnoredCustomHeadersMatcher());
        assertThat(auditConfigFilter.getDisabledCategories(), is(defaultDisabledCategories));
        assertTrue(auditConfigFilter.getDisabledRestCategories().isEmpty());
        assertTrue(auditConfigFilter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testConfig() {
        // arrange
        final Settings settings = Settings.builder()
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, false)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, false)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS, true)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_LOG_REQUEST_BODY, false)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_INDICES, false)
            .put(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_EXCLUDE_SENSITIVE_HEADERS, false)
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_REQUESTS, "test-request")
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_USERS, "test-user")
            .putList(ConfigConstants.SECURITY_AUDIT_IGNORE_HEADERS, "test-header")
            .putList(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES,
                BAD_HEADERS.toString(),
                SSL_EXCEPTION.toString()
            )
            .putList(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES,
                FAILED_LOGIN.toString(),
                MISSING_PRIVILEGES.toString()
            )
            .build();
        // act
        final AuditConfig.Filter auditConfigFilter = AuditConfig.Filter.from(settings);
        // assert
        assertFalse(auditConfigFilter.isRestApiAuditEnabled());
        assertFalse(auditConfigFilter.isTransportApiAuditEnabled());
        assertFalse(auditConfigFilter.shouldLogRequestBody());
        assertFalse(auditConfigFilter.shouldResolveIndices());
        assertTrue(auditConfigFilter.shouldResolveBulkRequests());
        assertFalse(auditConfigFilter.shouldExcludeSensitiveHeaders());
        assertThat(auditConfigFilter.getIgnoredAuditUsersMatcher(), is(WildcardMatcher.from(Collections.singleton("test-user"))));
        assertThat(auditConfigFilter.getIgnoredAuditRequestsMatcher(), is(WildcardMatcher.from(Collections.singleton("test-request"))));
        assertThat(auditConfigFilter.getIgnoredCustomHeadersMatcher(), is(WildcardMatcher.from(Collections.singleton("test-header"))));
        assertThat(EnumSet.of(BAD_HEADERS, SSL_EXCEPTION), is(auditConfigFilter.getDisabledRestCategories()));
        assertThat(EnumSet.of(FAILED_LOGIN, MISSING_PRIVILEGES), is(auditConfigFilter.getDisabledTransportCategories()));
    }

    @Test
    public void testNone() {
        // arrange
        final Settings settings = Settings.builder()
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_USERS, "NONE")
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES, "None")
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, "none")
            .build();
        // act
        final AuditConfig.Filter auditConfigFilter = AuditConfig.Filter.from(settings);
        // assert
        assertSame(WildcardMatcher.NONE, auditConfigFilter.getIgnoredAuditUsersMatcher());
        assertTrue(auditConfigFilter.getDisabledRestCategories().isEmpty());
        assertTrue(auditConfigFilter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testNoneViaMap() throws Exception {
        // "NONE" sentinel should clear disabled categories and ignored users when set via the REST/Map path
        final Map<String, Object> properties = new HashMap<>();
        properties.put(FilterEntries.IGNORE_USERS.getKey(), List.of("NONE"));
        properties.put(FilterEntries.DISABLE_REST_CATEGORIES.getKey(), List.of("None"));
        properties.put(FilterEntries.DISABLE_TRANSPORT_CATEGORIES.getKey(), List.of("none"));

        final AuditConfig.Filter auditConfigFilter = AuditConfig.Filter.from(properties);

        assertSame(WildcardMatcher.NONE, auditConfigFilter.getIgnoredAuditUsersMatcher());
        assertTrue(auditConfigFilter.getDisabledRestCategories().isEmpty());
        assertTrue(auditConfigFilter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testEmpty() {
        // arrange
        final Settings settings = Settings.builder()
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_USERS, Collections.emptyList())
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_REQUESTS, Collections.emptyList())
            .putList(ConfigConstants.SECURITY_AUDIT_IGNORE_HEADERS, Collections.emptyList())
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES, Collections.emptyList())
            .putList(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES, Collections.emptyList())
            .build();
        // act
        final AuditConfig.Filter auditConfigFilter = AuditConfig.Filter.from(settings);
        // assert
        assertSame(WildcardMatcher.NONE, auditConfigFilter.getIgnoredAuditUsersMatcher());
        assertTrue(auditConfigFilter.getDisabledRestCategories().isEmpty());
        assertTrue(auditConfigFilter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testFilterEntries() {
        assertThat(FilterEntries.ENABLE_REST.getKey(), equalTo("enable_rest"));
        assertThat(FilterEntries.ENABLE_REST.getKeyWithNamespace(), equalTo("plugins.security.audit.config.enable_rest"));
        assertThat(FilterEntries.ENABLE_REST.getLegacyKeyWithNamespace(), equalTo("opendistro_security.audit.enable_rest"));
        assertThat(
            FilterEntries.ENABLE_QUERY_COMPLETED.getKeyWithNamespace(),
            equalTo(SecuritySettings.AUDIT_ENABLE_QUERY_COMPLETED.getKey())
        );
    }

    @Test
    public void fromSettingBoolean() {
        final FilterEntries entry = FilterEntries.ENABLE_REST;

        // Use primary key
        final Settings settings1 = Settings.builder()
            .put(entry.getKeyWithNamespace(), false)
            .put(entry.getLegacyKeyWithNamespace(), true)
            .build();
        assertThat(AuditConfig.Filter.fromSettingBoolean(settings1, entry, true), equalTo(false));

        // Use fallback key
        final Settings settings2 = Settings.builder().put(entry.getLegacyKeyWithNamespace(), false).build();
        assertThat(AuditConfig.Filter.fromSettingBoolean(settings2, entry, true), equalTo(false));

        // Use default
        assertThat(AuditConfig.Filter.fromSettingBoolean(Settings.builder().build(), entry, true), equalTo(true));
    }

    @Test
    public void fromSettingStringSet() {
        final FilterEntries entry = FilterEntries.IGNORE_USERS;

        // Use primary key
        final Settings settings1 = Settings.builder()
            .putList(entry.getKeyWithNamespace(), "abc")
            .putList(entry.getLegacyKeyWithNamespace(), "def")
            .build();
        assertThat(AuditConfig.Filter.fromSettingStringSet(settings1, entry, List.of("xyz")), equalTo(ImmutableSet.of("abc")));

        // Use fallback key
        final Settings settings2 = Settings.builder().putList(entry.getLegacyKeyWithNamespace(), "def").build();
        assertThat(AuditConfig.Filter.fromSettingStringSet(settings2, entry, List.of("xyz")), equalTo(ImmutableSet.of("def")));

        // Use default
        assertThat(
            AuditConfig.Filter.fromSettingStringSet(Settings.builder().build(), entry, List.of("xyz")),
            equalTo(ImmutableSet.of("xyz"))
        );
    }

    @Test
    public void fromSettingParseAuditCategory() {
        final FilterEntries entry = FilterEntries.DISABLE_REST_CATEGORIES;
        final Function<Settings, Set<AuditCategory>> parse = (settings) -> AuditCategory.parse(
            AuditConfig.Filter.fromSettingStringSet(settings, entry, ConfigConstants.SECURITY_AUDIT_DISABLED_CATEGORIES_DEFAULT)
        );

        final Settings noValues = Settings.builder().build();
        assertThat(parse.apply(noValues), equalTo(AuditCategory.parse(ConfigConstants.SECURITY_AUDIT_DISABLED_CATEGORIES_DEFAULT)));

        final Settings legacySettingNone = Settings.builder().put(entry.getLegacyKeyWithNamespace(), "NONE").build();
        assertThat(parse.apply(legacySettingNone), equalTo(ImmutableSet.of()));

        final Settings legacySettingValue = Settings.builder().put(entry.getLegacyKeyWithNamespace(), AUTHENTICATED.name()).build();
        assertThat(parse.apply(legacySettingValue), equalTo(ImmutableSet.of(AUTHENTICATED)));

        final Settings legacySettingMultipleValues = Settings.builder()
            .putList(entry.getLegacyKeyWithNamespace(), AUTHENTICATED.name(), BAD_HEADERS.name())
            .build();
        assertThat(parse.apply(legacySettingMultipleValues), equalTo(ImmutableSet.of(AUTHENTICATED, BAD_HEADERS)));

        final Settings settingNone = Settings.builder()
            .put(entry.getKeyWithNamespace(), "NONE")
            .put(entry.getLegacyKeyWithNamespace(), FAILED_LOGIN.name())
            .build();
        assertThat(parse.apply(settingNone), equalTo(ImmutableSet.of()));

        final Settings settingValue = Settings.builder()
            .put(entry.getKeyWithNamespace(), AUTHENTICATED.name())
            .put(entry.getLegacyKeyWithNamespace(), FAILED_LOGIN.name())
            .build();
        assertThat(parse.apply(settingValue), equalTo(ImmutableSet.of(AUTHENTICATED)));

        final Settings settingMultipleValues = Settings.builder()
            .putList(entry.getKeyWithNamespace(), AUTHENTICATED.name(), BAD_HEADERS.name())
            .put(entry.getLegacyKeyWithNamespace(), FAILED_LOGIN.name())
            .build();
        assertThat(parse.apply(settingMultipleValues), equalTo(ImmutableSet.of(AUTHENTICATED, BAD_HEADERS)));

        final Settings settingMultipleValuesString = Settings.builder()
            .put(entry.getKeyWithNamespace(), AUTHENTICATED.name() + "," + BAD_HEADERS.name())
            .put(entry.getLegacyKeyWithNamespace(), FAILED_LOGIN.name())
            .build();
        assertThat(parse.apply(settingMultipleValues), equalTo(ImmutableSet.of(AUTHENTICATED, BAD_HEADERS)));
    }

    @Test
    public void testUnifiedDisabledCategoriesParsedCorrectly() {
        // When disabled_categories is set, it should be parsed into the set
        final Settings settings = Settings.builder()
            .putList("plugins.security.audit.config.disabled_categories", "FAILED_LOGIN", "SSL_EXCEPTION")
            .build();
        final AuditConfig.Filter filter = AuditConfig.Filter.from(settings);

        assertThat(filter.getDisabledCategories(), equalTo(EnumSet.of(FAILED_LOGIN, SSL_EXCEPTION)));
    }

    @Test
    public void testSplitSettingsWorkWhenUnifiedNotSet() {
        // When disabled_categories is NOT set, split settings still work independently
        final Settings settings = Settings.builder()
            .putList("plugins.security.audit.config.disabled_rest_categories", "AUTHENTICATED")
            .putList("plugins.security.audit.config.disabled_transport_categories", "FAILED_LOGIN")
            .build();
        final AuditConfig.Filter filter = AuditConfig.Filter.from(settings);

        assertTrue(filter.getDisabledCategories().isEmpty());
        assertThat(filter.getDisabledRestCategories(), equalTo(EnumSet.of(AUTHENTICATED)));
        assertThat(filter.getDisabledTransportCategories(), equalTo(EnumSet.of(FAILED_LOGIN)));
    }

    @Test
    public void testUnifiedAndSplitWorkInTandem() {
        // When both unified and split are set, they work together (union)
        final Settings settings = Settings.builder()
            .putList("plugins.security.audit.config.disabled_categories", "BAD_HEADERS")
            .putList("plugins.security.audit.config.disabled_rest_categories", "AUTHENTICATED")
            .putList("plugins.security.audit.config.disabled_transport_categories", "FAILED_LOGIN")
            .build();
        final AuditConfig.Filter filter = AuditConfig.Filter.from(settings);

        // Unified has BAD_HEADERS
        assertThat(filter.getDisabledCategories(), equalTo(EnumSet.of(BAD_HEADERS)));
        // Split settings are still preserved independently
        assertThat(filter.getDisabledRestCategories(), equalTo(EnumSet.of(AUTHENTICATED)));
        assertThat(filter.getDisabledTransportCategories(), equalTo(EnumSet.of(FAILED_LOGIN)));
    }

    @Test
    public void testDefaultDisabledCategoriesWhenNothingConfigured() {
        // When nothing is configured, disabled_categories holds the defaults and the split settings are empty
        final AuditConfig.Filter filter = AuditConfig.Filter.from(Settings.EMPTY);

        assertThat(
            filter.getDisabledCategories(),
            equalTo(AuditCategory.parse(ConfigConstants.SECURITY_AUDIT_DISABLED_CATEGORIES_DEFAULT))
        );
        assertTrue(filter.getDisabledRestCategories().isEmpty());
        assertTrue(filter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testEmptyUnifiedDisabledCategories() {
        // Explicitly setting disabled_categories to empty means it adds nothing
        final Settings settings = Settings.builder().putList("plugins.security.audit.config.disabled_categories").build();
        final AuditConfig.Filter filter = AuditConfig.Filter.from(settings);

        assertTrue(filter.getDisabledCategories().isEmpty());
    }

    @Test
    public void testUnifiedAndSplitAreIndependent() {
        // Unified has MISSING_PRIVILEGES, split has AUTHENTICATED (rest) and FAILED_LOGIN (transport)
        // Both are stored independently — no override
        final Settings settings = Settings.builder()
            .putList("plugins.security.audit.config.disabled_categories", "MISSING_PRIVILEGES")
            .putList("plugins.security.audit.config.disabled_rest_categories", "AUTHENTICATED")
            .putList("plugins.security.audit.config.disabled_transport_categories", "FAILED_LOGIN")
            .build();
        final AuditConfig.Filter filter = AuditConfig.Filter.from(settings);

        // Unified has only MISSING_PRIVILEGES
        assertThat(filter.getDisabledCategories(), equalTo(EnumSet.of(MISSING_PRIVILEGES)));
        // Split settings remain as configured
        assertThat(filter.getDisabledRestCategories(), equalTo(EnumSet.of(AUTHENTICATED)));
        assertThat(filter.getDisabledTransportCategories(), equalTo(EnumSet.of(FAILED_LOGIN)));
    }

    @Test
    public void testDefaultsReplacedWhenOnlyUnifiedSet() {
        // Only disabled_categories is configured: it replaces the defaults, so categories like RESOURCE_*
        // can be enabled with the unified setting alone
        final Settings settings = Settings.builder()
            .putList("plugins.security.audit.config.disabled_categories", "AUTHENTICATED", "GRANTED_PRIVILEGES")
            .build();
        final AuditConfig.Filter filter = AuditConfig.Filter.from(settings);

        assertThat(filter.getDisabledCategories(), equalTo(EnumSet.of(AUTHENTICATED, GRANTED_PRIVILEGES)));
        assertTrue(filter.getDisabledRestCategories().isEmpty());
        assertTrue(filter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testDefaultsReplacedWhenOnlyUnifiedSetViaMap() {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(
            Map.of(FilterEntries.DISABLE_CATEGORIES.getKey(), List.of("AUTHENTICATED", "GRANTED_PRIVILEGES"))
        );

        assertThat(filter.getDisabledCategories(), equalTo(EnumSet.of(AUTHENTICATED, GRANTED_PRIVILEGES)));
        assertTrue(filter.getDisabledRestCategories().isEmpty());
        assertTrue(filter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testMissingSplitKeyIsEmptyViaMap() {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(
            Map.of(
                FilterEntries.DISABLE_CATEGORIES.getKey(),
                List.of("GRANTED_PRIVILEGES"),
                FilterEntries.DISABLE_REST_CATEGORIES.getKey(),
                List.of("AUTHENTICATED")
            )
        );

        assertThat(filter.getDisabledCategories(), equalTo(EnumSet.of(GRANTED_PRIVILEGES)));
        assertThat(filter.getDisabledRestCategories(), equalTo(EnumSet.of(AUTHENTICATED)));
        assertTrue(filter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testDefaultsAppliedWhenNothingConfiguredViaMap() {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(Map.of());

        assertThat(
            filter.getDisabledCategories(),
            equalTo(AuditCategory.parse(ConfigConstants.SECURITY_AUDIT_DISABLED_CATEGORIES_DEFAULT))
        );
        assertTrue(filter.getDisabledRestCategories().isEmpty());
        assertTrue(filter.getDisabledTransportCategories().isEmpty());
    }

    @Test
    public void testDefaultsReplacedWhenOnlySplitSetViaMap() {
        // Deprecated split settings alone also replace the defaults, e.g. to audit everything with []
        final AuditConfig.Filter filter = AuditConfig.Filter.from(
            Map.of(
                FilterEntries.DISABLE_REST_CATEGORIES.getKey(),
                List.of(),
                FilterEntries.DISABLE_TRANSPORT_CATEGORIES.getKey(),
                List.of()
            )
        );

        assertTrue(filter.getDisabledCategories().isEmpty());
        assertTrue(filter.getDisabledRestCategories().isEmpty());
        assertTrue(filter.getDisabledTransportCategories().isEmpty());
    }
}
