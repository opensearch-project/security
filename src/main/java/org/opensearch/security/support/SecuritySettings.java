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

package org.opensearch.security.support;

import java.util.Collections;
import java.util.List;
import java.util.function.Function;

import org.opensearch.common.settings.Setting;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentConstraints;
import org.opensearch.security.auditlog.config.AuditConfig;

public class SecuritySettings {
    public static final Setting<Boolean> LEGACY_OPENDISTRO_SSL_DUAL_MODE_SETTING = Setting.boolSetting(
        ConfigConstants.LEGACY_OPENDISTRO_SECURITY_CONFIG_SSL_DUAL_MODE_ENABLED,
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Deprecated
    ); // Not filtered
    public static final Setting<Boolean> SSL_DUAL_MODE_SETTING = Setting.boolSetting(
        ConfigConstants.SECURITY_CONFIG_SSL_DUAL_MODE_ENABLED,
        LEGACY_OPENDISTRO_SSL_DUAL_MODE_SETTING,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    ); // Not filtered

    public static final Setting<Integer> CACHE_TTL_SETTING = Setting.intSetting(
        ConfigConstants.SECURITY_CACHE_TTL_MINUTES,
        60,
        0,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    ); // Not filtered

    /**
     * Turns on the limit on concurrent internal-user password verifications and the cache of failed credential checks.
     * Off (default): passwords are verified without either, and the three settings below have no effect.
     */
    public static final Setting<Boolean> PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING = Setting.boolSetting(
        ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED,
        ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED_DEFAULT,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    ); // Not filtered

    /**
     * Concurrent internal-user password verifications per node: -1 (default) = max(2, processors / 2), 0 = no limit.
     * Applies only while {@link #PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING} is true.
     */
    public static final Setting<Integer> MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING = Setting.intSetting(
        ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS,
        ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS_AUTO,
        ConfigConstants.SECURITY_AUTH_MAX_CONCURRENT_PASSWORD_VERIFICATIONS_AUTO,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    ); // Not filtered

    /**
     * Minutes a failed internal-user credential check is remembered; 0 turns the cache off.
     * Applies only while {@link #PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING} is true.
     */
    public static final Setting<Integer> INCORRECT_CREDENTIAL_CACHE_TTL_SETTING = Setting.intSetting(
        ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_TTL_MINUTES,
        ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_TTL_MINUTES_DEFAULT,
        0,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    ); // Not filtered

    /**
     * Maximum remembered failed internal-user credential checks; 0 turns the cache off.
     * Applies only while {@link #PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING} is true.
     */
    public static final Setting<Integer> INCORRECT_CREDENTIAL_CACHE_MAX_SIZE_SETTING = Setting.intSetting(
        ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_MAX_SIZE,
        ConfigConstants.SECURITY_CACHE_INCORRECT_CREDENTIAL_MAX_SIZE_DEFAULT,
        0,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    ); // Not filtered

    public static final Setting<Boolean> USER_ATTRIBUTE_SERIALIZATION_ENABLED_SETTING = Setting.boolSetting(
        ConfigConstants.USER_ATTRIBUTE_SERIALIZATION_ENABLED,
        ConfigConstants.USER_ATTRIBUTE_SERIALIZATION_ENABLED_DEFAULT,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    ); // Not filtered

    /**
     * Disables environment variable substitution when security configuration is loaded.
     */
    public static final Setting<Boolean> DISABLE_ENVVAR_REPLACEMENT_SETTING = Setting.boolSetting(
        ConfigConstants.SECURITY_DISABLE_ENVVAR_REPLACEMENT,
        false,
        Setting.Property.NodeScope,
        Setting.Property.Filtered
    );

    public static final Setting<Boolean> DLS_WRITE_BLOCKED = Setting.boolSetting(
        ConfigConstants.SECURITY_DLS_WRITE_BLOCKED,
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    );

    /**
     * Whether filter-level DLS computes relevance statistics over the documents the DLS query admits, rather than over
     * the whole shard.
     * <p>
     * Applies only to filter-level DLS: the {@code filter_level} mode, and the {@code adaptive} mode when it chooses
     * filter level. Reader-level DLS, hybrid queries and cross-cluster searches keep whole-shard statistics. A search
     * through a {@code filtered_stats} alias, or of a point in time created through one, keeps the statistics of the
     * alias filter, which can include documents that the DLS rule does not admit. Such a search also keeps whole-shard
     * statistics on its other indices, because all shards of a search share one query. Off by default because it changes
     * the scores of existing DLS searches. It has no effect unless the core visible subset statistics feature is enabled,
     * which must be the case on every node.
     */
    public static final Setting<Boolean> DLS_VISIBLE_SUBSET_STATISTICS = Setting.boolSetting(
        ConfigConstants.SECURITY_DLS_VISIBLE_SUBSET_STATISTICS,
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    );

    // Deprecated alias of ALLOW_NOW_IN_DLS. Kept so clusters still setting plugins.security.unsupported.allow_now_in_dls
    // continue to work; slated for removal in the next major version.
    public static final Setting<Boolean> LEGACY_UNSUPPORTED_ALLOW_NOW_IN_DLS = Setting.boolSetting(
        ConfigConstants.SECURITY_UNSUPPORTED_ALLOW_NOW_IN_DLS,
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Deprecated
    );

    public static final Setting<Boolean> ALLOW_NOW_IN_DLS = Setting.boolSetting(
        ConfigConstants.SECURITY_ALLOW_NOW_IN_DLS,
        LEGACY_UNSUPPORTED_ALLOW_NOW_IN_DLS,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> DFM_EMPTY_OVERRIDES_ALL_SETTING = Setting.boolSetting(
        ConfigConstants.SECURITY_DFM_EMPTY_OVERRIDES_ALL,
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    // Maximum number of resources one bulk PUT to a Security REST API collection endpoint may carry. Dynamic so a security
    // admin can raise it for a one-off import without a rolling restart; Sensitive so only callers holding a
    // plugins.security.restapi.roles_enabled role may change it.
    public static final Setting<Integer> RESTAPI_BULK_MAX_ENTRIES = Setting.intSetting(
        ConfigConstants.SECURITY_RESTAPI_BULK_MAX_ENTRIES,
        ConfigConstants.SECURITY_RESTAPI_BULK_MAX_ENTRIES_DEFAULT,
        ConfigConstants.SECURITY_RESTAPI_BULK_MAX_ENTRIES_MIN,
        ConfigConstants.SECURITY_RESTAPI_BULK_MAX_ENTRIES_MAX,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Filtered,
        Setting.Property.Sensitive
    );

    // Longest string a Security REST API request body may carry. Dynamic so an operator can change it without a rolling
    // restart; Sensitive so only callers holding a plugins.security.restapi.roles_enabled role may change it.
    public static final Setting<Integer> RESTAPI_MAX_STRING_LENGTH = Setting.intSetting(
        ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH,
        // A JVM property can set the XContent limit below the default; the default must stay within the bounds.
        Math.min(ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH_DEFAULT, XContentConstraints.DEFAULT_MAX_STRING_LEN),
        1,
        XContentConstraints.DEFAULT_MAX_STRING_LEN,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Filtered,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> SYSTEM_INDICES_RESTORE_INDICES_SETTING = Setting.listSetting(
        ConfigConstants.SECURITY_SYSTEM_INDICES_RESTORE_INDICES_KEY,
        ConfigConstants.SECURITY_SYSTEM_INDICES_RESTORE_INDICES_DEFAULT,
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> SYSTEM_INDICES_RESTORE_DYNAMIC_ENABLED_SETTING = Setting.boolSetting(
        ConfigConstants.SECURITY_SYSTEM_INDICES_RESTORE_DYNAMIC_ENABLED_KEY,
        ConfigConstants.SECURITY_SYSTEM_INDICES_RESTORE_DYNAMIC_ENABLED_DEFAULT,
        Setting.Property.NodeScope,
        Setting.Property.Final
    );

    public static final Setting<Boolean> AUDIT_ENABLED_SETTING = Setting.boolSetting(
        ConfigConstants.SECURITY_AUDIT_ENABLED,
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> AUDIT_ENABLE_STANDALONE = Setting.boolSetting(
        ConfigConstants.SECURITY_AUDIT_ENABLE_STANDALONE,
        false,
        Setting.Property.NodeScope
    );

    // Dynamic audit filter settings
    private static final String AUDIT_CONFIG_PREFIX = "plugins.security.audit.config.";

    public static final Setting<Boolean> AUDIT_LOG_REQUEST_BODY = Setting.boolSetting(
        AUDIT_CONFIG_PREFIX + "log_request_body",
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> AUDIT_RESOLVE_BULK_REQUESTS = Setting.boolSetting(
        AUDIT_CONFIG_PREFIX + "resolve_bulk_requests",
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> AUDIT_RESOLVE_INDICES = Setting.boolSetting(
        AUDIT_CONFIG_PREFIX + "resolve_indices",
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> AUDIT_EXCLUDE_SENSITIVE_HEADERS = Setting.boolSetting(
        AUDIT_CONFIG_PREFIX + "exclude_sensitive_headers",
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> AUDIT_ENABLE_REST = Setting.boolSetting(
        AUDIT_CONFIG_PREFIX + "enable_rest",
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> AUDIT_ENABLE_TRANSPORT = Setting.boolSetting(
        AUDIT_CONFIG_PREFIX + "enable_transport",
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> AUDIT_DISABLED_CATEGORIES = Setting.listSetting(
        AUDIT_CONFIG_PREFIX + "disabled_categories",
        ConfigConstants.SECURITY_AUDIT_DISABLED_CATEGORIES_DEFAULT,
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> AUDIT_DISABLED_REST_CATEGORIES = Setting.listSetting(
        AUDIT_CONFIG_PREFIX + "disabled_rest_categories",
        Collections.emptyList(),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> AUDIT_DISABLED_TRANSPORT_CATEGORIES = Setting.listSetting(
        AUDIT_CONFIG_PREFIX + "disabled_transport_categories",
        Collections.emptyList(),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> AUDIT_IGNORE_USERS = Setting.listSetting(
        AUDIT_CONFIG_PREFIX + "ignore_users",
        List.of("kibanaserver"),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> AUDIT_IGNORE_REQUESTS = Setting.listSetting(
        AUDIT_CONFIG_PREFIX + "ignore_requests",
        Collections.emptyList(),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> AUDIT_IGNORE_HEADERS = Setting.listSetting(
        AUDIT_CONFIG_PREFIX + "ignore_headers",
        Collections.emptyList(),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    // Dynamic compliance settings
    public static final String COMPLIANCE_PREFIX = "plugins.security.audit.compliance.";

    public static final Setting<Boolean> COMPLIANCE_ENABLED = Setting.boolSetting(
        COMPLIANCE_PREFIX + "enabled",
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> COMPLIANCE_WRITE_WATCHED_INDICES = Setting.listSetting(
        COMPLIANCE_PREFIX + "write_watched_indices",
        Collections.emptyList(),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> COMPLIANCE_WRITE_METADATA_ONLY = Setting.boolSetting(
        COMPLIANCE_PREFIX + "write_metadata_only",
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> COMPLIANCE_WRITE_LOG_DIFFS = Setting.boolSetting(
        COMPLIANCE_PREFIX + "write_log_diffs",
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> COMPLIANCE_EXTERNAL_CONFIG_ENABLED = Setting.boolSetting(
        COMPLIANCE_PREFIX + "external_config",
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> COMPLIANCE_INTERNAL_CONFIG_ENABLED = Setting.boolSetting(
        COMPLIANCE_PREFIX + "internal_config",
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<Boolean> COMPLIANCE_READ_METADATA_ONLY = Setting.boolSetting(
        COMPLIANCE_PREFIX + "read_metadata_only",
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> COMPLIANCE_READ_WATCHED_FIELDS = Setting.listSetting(
        COMPLIANCE_PREFIX + "read_watched_fields",
        Collections.emptyList(),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> COMPLIANCE_READ_IGNORE_USERS = Setting.listSetting(
        COMPLIANCE_PREFIX + "read_ignore_users",
        AuditConfig.DEFAULT_IGNORED_USERS,
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    public static final Setting<List<String>> COMPLIANCE_WRITE_IGNORE_USERS = Setting.listSetting(
        COMPLIANCE_PREFIX + "write_ignore_users",
        AuditConfig.DEFAULT_IGNORED_USERS,
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic,
        Setting.Property.Sensitive
    );

    // Body logging exclusions — dynamic list of group names or raw patterns
    public static final Setting<List<String>> AUDIT_BODY_LOGGING_EXCLUSIONS = Setting.listSetting(
        AUDIT_CONFIG_PREFIX + "body_logging_exclusions",
        Collections.emptyList(),
        Function.identity(),
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    );

    // Action groups prefix — registered as group setting to accept any sub-key
    public static final Setting<Settings> AUDIT_ACTION_GROUPS = Setting.groupSetting(
        AUDIT_CONFIG_PREFIX + "action_groups.",
        Setting.Property.NodeScope
    );

    // CCS: ignore source-propagated security roles on the remote cluster
    public static final Setting<Boolean> CCS_IGNORE_SOURCE_SECURITY_ROLES_SETTING = Setting.boolSetting(
        ConfigConstants.SECURITY_CCS_IGNORE_SOURCE_SECURITY_ROLES,
        false,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    )
        .withDescription(
            "Ignores security roles forwarded by a remote cluster when authorizing incoming cross-cluster requests. "
                + "The user's identity and backend roles remain available for local role mapping."
        );

    // Deprecated: selects the inter-cluster request evaluator by class name via reflection. Kept so clusters still setting
    // plugins.security.cert.intercluster_request_evaluator_class continue to work; to be removed in a future major version (see #6479).
    public static final Setting<String> LEGACY_INTERCLUSTER_REQUEST_EVALUATOR_CLASS = Setting.simpleString(
        ConfigConstants.SECURITY_INTERCLUSTER_REQUEST_EVALUATOR_CLASS,
        Setting.Property.NodeScope,
        Setting.Property.Filtered,
        Setting.Property.Deprecated
    );

    public static final List<String> INTERCLUSTER_REQUEST_EVALUATOR_VALUES = List.of(
        ConfigConstants.INTERCLUSTER_REQUEST_EVALUATOR_DEFAULT,
        ConfigConstants.INTERCLUSTER_REQUEST_EVALUATOR_OID
    );

    public static final Setting<String> INTERCLUSTER_REQUEST_EVALUATOR = Setting.simpleString(
        ConfigConstants.SECURITY_INTERCLUSTER_REQUEST_EVALUATOR,
        ConfigConstants.INTERCLUSTER_REQUEST_EVALUATOR_DEFAULT,
        value -> {
            if (!INTERCLUSTER_REQUEST_EVALUATOR_VALUES.contains(value)) {
                throw new IllegalArgumentException(
                    "Setting ["
                        + ConfigConstants.SECURITY_INTERCLUSTER_REQUEST_EVALUATOR
                        + "] must be one of "
                        + INTERCLUSTER_REQUEST_EVALUATOR_VALUES
                        + " but was ["
                        + value
                        + "]"
                );
            }
        },
        Setting.Property.NodeScope,
        Setting.Property.Filtered
    );
}
