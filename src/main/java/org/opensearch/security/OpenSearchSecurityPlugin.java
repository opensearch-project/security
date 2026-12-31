/*
 * Copyright 2015-2018 _floragunn_ GmbH
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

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

package org.opensearch.security;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.net.ssl.SSLEngine;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.lucene.search.QueryCachingPolicy;
import org.apache.lucene.search.Weight;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.util.encoders.Hex;

import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.Version;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.bulk.BulkAction;
import org.opensearch.action.search.PitService;
import org.opensearch.action.search.SearchScrollAction;
import org.opensearch.action.support.ActionFilter;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.NamedDiff;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.SuppressLoggerChecks;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.lifecycle.Lifecycle;
import org.opensearch.common.lifecycle.LifecycleComponent;
import org.opensearch.common.lifecycle.LifecycleListener;
import org.opensearch.common.logging.DeprecationLogger;
import org.opensearch.common.network.NetworkModule;
import org.opensearch.common.network.NetworkService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.IndexScopedSettings;
import org.opensearch.common.settings.Setting;
import org.opensearch.common.settings.Setting.Property;
import org.opensearch.common.settings.SettingUpgrader;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsFilter;
import org.opensearch.common.util.BigArrays;
import org.opensearch.common.util.PageCacheRecycler;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.index.Index;
import org.opensearch.core.indices.breaker.CircuitBreakerService;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.transport.TransportResponse;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.env.Environment;
import org.opensearch.env.NodeEnvironment;
import org.opensearch.extensions.ExtensionsManager;
import org.opensearch.http.HttpServerTransport;
import org.opensearch.http.HttpServerTransport.Dispatcher;
import org.opensearch.http.netty4.Netty4CompositeHttpServerTransport;
import org.opensearch.http.netty4.Netty4Http3ServerTransport;
import org.opensearch.http.netty4.http3.Http3Utils;
import org.opensearch.http.netty4.ssl.SecureNetty4HttpServerTransport;
import org.opensearch.identity.PluginSubject;
import org.opensearch.identity.Subject;
import org.opensearch.index.IndexModule;
import org.opensearch.index.cache.query.QueryCache;
import org.opensearch.index.security.ReadAccessPolicyProvider;
import org.opensearch.indices.IndicesService;
import org.opensearch.indices.SystemIndexDescriptor;
import org.opensearch.plugins.AccessPolicyProviderPlugin;
import org.opensearch.plugins.ClusterPlugin;
import org.opensearch.plugins.ExtensiblePlugin;
import org.opensearch.plugins.ExtensionAwarePlugin;
import org.opensearch.plugins.IdentityPlugin;
import org.opensearch.plugins.MapperPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.plugins.ReloadablePlugin;
import org.opensearch.plugins.SecureHttpTransportSettingsProvider;
import org.opensearch.plugins.SecureSettingsFactory;
import org.opensearch.plugins.SecureTransportSettingsProvider;
import org.opensearch.repositories.RepositoriesService;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.rest.RestHeaderDefinition;
import org.opensearch.rest.RestRequest;
import org.opensearch.script.ScriptService;
import org.opensearch.search.internal.InternalScrollSearchRequest;
import org.opensearch.search.internal.ReaderContext;
import org.opensearch.search.internal.SearchContext;
import org.opensearch.search.query.QuerySearchResult;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.action.apitokens.ApiTokenAction;
import org.opensearch.security.action.apitokens.ApiTokenRepository;
import org.opensearch.security.action.apitokens.ApiTokenUpdateAction;
import org.opensearch.security.action.configupdate.ConfigUpdateAction;
import org.opensearch.security.action.configupdate.SecurityConfigWriteAction;
import org.opensearch.security.action.configupdate.TransportConfigUpdateAction;
import org.opensearch.security.action.configupdate.TransportSecurityConfigWriteAction;
import org.opensearch.security.action.onbehalf.CreateOnBehalfOfTokenAction;
import org.opensearch.security.action.whoami.TransportWhoAmIAction;
import org.opensearch.security.action.whoami.WhoAmIAction;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.AuditLogSslExceptionHandler;
import org.opensearch.security.auditlog.NullAuditLog;
import org.opensearch.security.auditlog.config.AuditConfig;
import org.opensearch.security.auditlog.config.AuditConfig.Filter.FilterEntries;
import org.opensearch.security.auditlog.impl.AbstractAuditLog;
import org.opensearch.security.auditlog.impl.AuditCategory;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auth.BackendRegistry;
import org.opensearch.security.auth.RolesInjector;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.authtoken.jwt.LegacyRolesClaimFormat;
import org.opensearch.security.authtoken.jwt.OnBehalfOfKeys;
import org.opensearch.security.compliance.ComplianceIndexingOperationListener;
import org.opensearch.security.compliance.ComplianceIndexingOperationListenerImpl;
import org.opensearch.security.compliance.ComplianceReadIndexSearcherWrapper;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.configuration.CompatConfig;
import org.opensearch.security.configuration.ConfigurationRepository;
import org.opensearch.security.configuration.DlsFlsRequestValve;
import org.opensearch.security.configuration.DlsFlsValveImpl;
import org.opensearch.security.configuration.Salt;
import org.opensearch.security.configuration.SecurityConfigVersionHandler;
import org.opensearch.security.configuration.SecurityFlsDlsIndexSearcherWrapper;
import org.opensearch.security.dlic.rest.api.Endpoint;
import org.opensearch.security.dlic.rest.api.RegisteredActions;
import org.opensearch.security.dlic.rest.api.SecurityRestApiActions;
import org.opensearch.security.dlic.rest.api.ssl.CertificatesActionType;
import org.opensearch.security.dlic.rest.api.ssl.TransportCertificatesInfoNodesAction;
import org.opensearch.security.dlic.rest.validation.PasswordValidator;
import org.opensearch.security.dlic.rest.validation.RolePermissionValidator;
import org.opensearch.security.filter.AuditActionFilter;
import org.opensearch.security.filter.AuditTransportInterceptor;
import org.opensearch.security.filter.SecurityFilter;
import org.opensearch.security.filter.SecurityRestFilter;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.hasher.PasswordHasherFactory;
import org.opensearch.security.http.NonSslHttpServerTransport;
import org.opensearch.security.http.XFFResolver;
import org.opensearch.security.identity.SecurePluginSubject;
import org.opensearch.security.identity.SecurityTokenManager;
import org.opensearch.security.privileges.ConfigurableRoleMapper;
import org.opensearch.security.privileges.PrivilegesConfiguration;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluationException;
import org.opensearch.security.privileges.PrivilegesEvaluator;
import org.opensearch.security.privileges.ResourceAccessEvaluator;
import org.opensearch.security.privileges.RestLayerPrivilegesEvaluator;
import org.opensearch.security.privileges.RoleMapper;
import org.opensearch.security.privileges.actionlevel.RoleBasedActionPrivileges;
import org.opensearch.security.privileges.dlsfls.DlsFlsBaseContext;
import org.opensearch.security.privileges.dlsfls.ReadAccessPolicyProviderImpl;
import org.opensearch.security.resources.PluginDefaultRolesHelper;
import org.opensearch.security.resources.ResourceAccessControlClient;
import org.opensearch.security.resources.ResourceAccessHandler;
import org.opensearch.security.resources.ResourceAccessLevelHelper;
import org.opensearch.security.resources.ResourceIndexListener;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.resources.ResourceSharingIndexHandler;
import org.opensearch.security.resources.api.list.AccessibleResourcesRestAction;
import org.opensearch.security.resources.api.list.ResourceTypesRestAction;
import org.opensearch.security.resources.api.share.ShareAction;
import org.opensearch.security.resources.api.share.ShareRestAction;
import org.opensearch.security.resources.api.share.ShareTransportAction;
import org.opensearch.security.resources.settings.ResourceSharingFeatureFlagSetting;
import org.opensearch.security.resources.settings.ResourceSharingProtectedResourcesSetting;
import org.opensearch.security.resources.sharing.ResourceSharing;
import org.opensearch.security.rest.DashboardsInfoAction;
import org.opensearch.security.rest.SecurityConfigUpdateAction;
import org.opensearch.security.rest.SecurityHealthAction;
import org.opensearch.security.rest.SecurityInfoAction;
import org.opensearch.security.rest.SecurityWhoAmIAction;
import org.opensearch.security.rest.TenantInfoAction;
import org.opensearch.security.securityconf.DynamicConfigFactory;
import org.opensearch.security.securityconf.DynamicConfigSecrets;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.RoleV7;
import org.opensearch.security.setting.DashboardsUrlSetting;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.setting.TransportPassiveAuthSetting;
import org.opensearch.security.spi.SecurityConfigExtension;
import org.opensearch.security.spi.resources.ResourceSharingExtension;
import org.opensearch.security.spi.resources.client.ResourceSharingClient;
import org.opensearch.security.ssl.ExternalSecurityKeyStore;
import org.opensearch.security.ssl.OpenSearchSecureSettingsFactory;
import org.opensearch.security.ssl.OpenSearchSecuritySSLPlugin;
import org.opensearch.security.ssl.SslExceptionHandler;
import org.opensearch.security.ssl.config.CertType;
import org.opensearch.security.ssl.http.netty.ValidatingDispatcher;
import org.opensearch.security.ssl.transport.DefaultPrincipalExtractor;
import org.opensearch.security.ssl.transport.PrincipalExtractor;
import org.opensearch.security.ssl.util.SSLConfigConstants;
import org.opensearch.security.state.SecurityMetadata;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.FipsMode;
import org.opensearch.security.support.GuardedSearchOperationWrapper;
import org.opensearch.security.support.HeaderHelper;
import org.opensearch.security.support.ModuleInfo;
import org.opensearch.security.support.ReflectionHelper;
import org.opensearch.security.support.SecurityIndexIdentity;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.transport.DefaultInterClusterRequestEvaluator;
import org.opensearch.security.transport.InterClusterRequestEvaluator;
import org.opensearch.security.transport.InterClusterRequestEvaluatorFactory;
import org.opensearch.security.transport.RemoteClusterIdentityPolicy;
import org.opensearch.security.transport.SecurityInterceptor;
import org.opensearch.security.user.User;
import org.opensearch.security.user.UserFactory;
import org.opensearch.security.user.UserService;
import org.opensearch.tasks.Task;
import org.opensearch.telemetry.tracing.Tracer;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.RemoteClusterService;
import org.opensearch.transport.Transport;
import org.opensearch.transport.Transport.Connection;
import org.opensearch.transport.TransportChannel;
import org.opensearch.transport.TransportInterceptor;
import org.opensearch.transport.TransportRequest;
import org.opensearch.transport.TransportRequestHandler;
import org.opensearch.transport.TransportRequestOptions;
import org.opensearch.transport.TransportResponseHandler;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.node.NodeClient;
import org.opensearch.transport.netty4.ssl.SecureNetty4Transport;
import org.opensearch.watcher.ResourceWatcherService;

import io.netty.handler.ssl.SslHandler;

import static org.opensearch.http.HttpTransportSettings.SETTING_HTTP_HTTP3_ENABLED;
import static org.opensearch.security.dlic.rest.api.RestApiAuthorizationEvaluator.ENDPOINTS_WITH_PERMISSIONS;
import static org.opensearch.security.dlic.rest.api.RestApiAuthorizationEvaluator.SECURITY_CONFIG_UPDATE;
import static org.opensearch.security.privileges.dlsfls.FieldMasking.Config.BLAKE2B_LEGACY_DEFAULT;
import static org.opensearch.security.resources.ResourceSharingIndexHandler.getSharingIndex;
import static org.opensearch.security.setting.DeprecatedSettings.checkForDeprecatedSetting;
import static org.opensearch.security.support.ConfigConstants.OPENDISTRO_SECURITY_AUTHENTICATED_USER;
import static org.opensearch.security.support.ConfigConstants.SECURITY_ALLOW_DEFAULT_INIT_SECURITYINDEX;
import static org.opensearch.security.support.ConfigConstants.SECURITY_ALLOW_DEFAULT_INIT_USE_CLUSTER_STATE;
import static org.opensearch.security.support.ConfigConstants.SECURITY_SSL_CERTIFICATES_HOT_RELOAD_ENABLED;
import static org.opensearch.security.support.ConfigConstants.SECURITY_SSL_CERT_RELOAD_ENABLED;
import static org.opensearch.security.support.ConfigConstants.SECURITY_UNSUPPORTED_RESTAPI_ALLOW_SECURITYCONFIG_MODIFICATION;

public final class OpenSearchSecurityPlugin extends OpenSearchSecuritySSLPlugin
    implements
        ClusterPlugin,
        MapperPlugin,
        IdentityPlugin,
        ExtensionAwarePlugin,
        ExtensiblePlugin,
        ReloadablePlugin,
        AccessPolicyProviderPlugin

{

    static final String PLUGIN_PERMISSIONS_FILE = "plugin-additional-permissions.yml";

    private static final String KEYWORD = ".keyword";
    private static final Logger actionTrace = LogManager.getLogger("opendistro_security_action_trace");
    private static final DeprecationLogger deprecationLogger = DeprecationLogger.getLogger(OpenSearchSecurityPlugin.class);
    private static final java.util.concurrent.atomic.AtomicLong lastCertWarnTime = new java.util.concurrent.atomic.AtomicLong(0);
    private static final long CERT_WARN_INTERVAL_MS = 60_000; // warn at most once per minute

    @Deprecated
    public static final String LEGACY_OPENDISTRO_PREFIX = "_opendistro/_security";
    public static final String PLUGINS_PREFIX = "_plugins/_security";

    private boolean sslCertReloadEnabled;
    // Set in createComponents (not in SSL-only mode); used by the transport SPI's node certificate check.
    private volatile InterClusterRequestEvaluator nodeCertificateEvaluator;
    private volatile SecurityInterceptor si;
    private volatile PrivilegesConfiguration privilegesConfiguration;
    private volatile ReadAccessPolicyProvider readAccessPolicyProvider;
    private volatile RoleMapper roleMapper;
    private volatile UserService userService;
    private volatile RestLayerPrivilegesEvaluator restLayerEvaluator;
    private volatile ConfigurationRepository cr;
    private volatile ApiTokenRepository apiTokenRepository;
    private final RolePermissionValidator rolePermissionValidator = new RolePermissionValidator();
    private final RegisteredActions registeredActions = new RegisteredActions();
    private volatile AdminDNs adminDns;
    private volatile ClusterService cs;
    private volatile AtomicReference<DiscoveryNode> localNode = new AtomicReference<>();
    private volatile AuditLog auditLog;
    private volatile BackendRegistry backendRegistry;
    private volatile SslExceptionHandler sslExceptionHandler;
    private volatile Client localClient;
    private final boolean disabled;
    private final Settings pluginSettings;
    private final DynamicConfigSecrets dynamicConfigSecrets;
    private volatile SecurityTokenManager tokenManager;
    private volatile DynamicConfigFactory dcf;
    private final List<String> demoCertHashes = new ArrayList<String>(3);
    private volatile SecurityFilter sf;
    private final AtomicReference<NamedXContentRegistry> namedXContentRegistry = new AtomicReference<>(NamedXContentRegistry.EMPTY);;
    private volatile DlsFlsRequestValve dlsFlsValve = null;
    private final OpensearchDynamicSetting<Boolean> transportPassiveAuthSetting;
    private final OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting;
    private final OpensearchDynamicSetting<List<String>> resourceSharingProtectedResourceTypesSetting;
    private final OpensearchDynamicSetting<String> dashboardsUrlSetting;
    private volatile PasswordHasher passwordHasher;
    private volatile DlsFlsBaseContext dlsFlsBaseContext;
    private ResourceSharingIndexHandler rsIndexHandler;
    private ResourceAccessHandler resourceAccessHandler;
    private final ResourcePluginInfo resourcePluginInfo = new ResourcePluginInfo();
    private volatile ResourceAccessEvaluator resourceAccessEvaluator;

    public static boolean isActionTraceEnabled() {

        return actionTrace.isTraceEnabled();
    }

    public static void traceAction(String message) {
        actionTrace.trace(message);
    }

    @SuppressLoggerChecks(reason = "Forwards the caller's format string and argument to the action trace logger")
    public static void traceAction(String message, Object p0) {
        actionTrace.trace(message, p0);
    }

    @Override
    public ReadAccessPolicyProvider getReadAccessPolicyProvider() {
        ReadAccessPolicyProvider readAccessPolicyProvider = this.readAccessPolicyProvider;
        if (readAccessPolicyProvider == null) {
            // Fail instead of returning no restrictions, so that a changed initialization order cannot disable DLS/FLS
            throw new IllegalStateException("getReadAccessPolicyProvider() was called before createComponents()");
        }
        return readAccessPolicyProvider;
    }

    @Override
    public void close() throws IOException {
        super.close();
        if (cr != null) {
            cr.close();
        }
        dynamicConfigSecrets.close();
        if (auditLog != null) {
            auditLog.close();
        }
    }

    private final SslExceptionHandler evaluateSslExceptionHandler() {
        if (client || disabled || sslConfig.isSslOnlyMode()) {
            return new SslExceptionHandler() {
            };
        }

        return Objects.requireNonNull(sslExceptionHandler);
    }

    /**
     * Initializes audit logging for SSL-only or disabled modes where the full security
     * stack is not bootstrapped. If audit type is configured, creates a real AuditLogImpl;
     * otherwise uses NullAuditLog.
     */
    private void initStandaloneAuditIfEnabled(
        Client localClient,
        ThreadPool threadPool,
        ClusterService clusterService,
        Environment environment
    ) {
        this.threadPool = threadPool;
        this.cs = clusterService;
        this.localClient = localClient;
        final Settings settings = environment.settings();
        final IndexNameExpressionResolver resolver = new IndexNameExpressionResolver(threadPool.getThreadContext());
        final boolean standaloneEnabled = SecuritySettings.AUDIT_ENABLE_STANDALONE.get(settings);
        final String auditType = settings.get(ConfigConstants.SECURITY_AUDIT_TYPE_DEFAULT, null);
        if (standaloneEnabled && auditType != null) {
            AuditLogImpl auditLogImpl = new AuditLogImpl(
                settings,
                configPath,
                localClient,
                threadPool,
                resolver,
                clusterService,
                environment,
                new UserFactory.Simple()
            );

            // Parse action groups and exclusions BEFORE setConfig so they're available
            // when onAuditConfigFilterChanged fires from security index reload
            Map<String, List<String>> actionGroups = parseActionGroups(settings);
            auditLogImpl.setNodeActionGroups(actionGroups);
            List<String> initialExclusions = SecuritySettings.AUDIT_BODY_LOGGING_EXCLUSIONS.get(settings);
            auditLogImpl.setNodeBodyLoggingExclusions(initialExclusions);

            auditLogImpl.setConfig(AuditConfig.from(settings));
            auditLog = auditLogImpl;
            warnIfAuthCategoriesEnabled(settings);

            // Register dynamic cluster setting listener for audit toggle
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_ENABLED_SETTING, newValue -> {
                log.info("Audit logging dynamically {} via cluster setting", newValue ? "enabled" : "disabled");
                auditLogImpl.setEnabled(newValue);
            });

            // Register dynamic cluster setting listeners for audit filter settings
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_LOG_REQUEST_BODY, newValue -> {
                log.info("Audit log_request_body dynamically set to {}", newValue);
                auditLogImpl.getFilter().setLogRequestBody(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_RESOLVE_BULK_REQUESTS, newValue -> {
                log.info("Audit resolve_bulk_requests dynamically set to {}", newValue);
                auditLogImpl.getFilter().setResolveBulkRequests(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_RESOLVE_INDICES, newValue -> {
                log.info("Audit resolve_indices dynamically set to {}", newValue);
                auditLogImpl.getFilter().setResolveIndices(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_EXCLUDE_SENSITIVE_HEADERS, newValue -> {
                log.info("Audit exclude_sensitive_headers dynamically set to {}", newValue);
                auditLogImpl.getFilter().setExcludeSensitiveHeaders(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_ENABLE_REST, newValue -> {
                log.info("Audit enable_rest dynamically set to {}", newValue);
                auditLogImpl.getFilter().setRestApiAuditEnabled(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_ENABLE_TRANSPORT, newValue -> {
                log.info("Audit enable_transport dynamically set to {}", newValue);
                auditLogImpl.getFilter().setTransportApiAuditEnabled(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_DISABLED_CATEGORIES, newValue -> {
                log.info("Audit disabled_categories dynamically updated");
                auditLogImpl.getFilter().setDisabledCategories(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_DISABLED_REST_CATEGORIES, newValue -> {
                log.info("Audit disabled_rest_categories dynamically updated");
                auditLogImpl.getFilter().setDisabledRestCategories(newValue);
            });
            clusterService.getClusterSettings()
                .addSettingsUpdateConsumer(SecuritySettings.AUDIT_DISABLED_TRANSPORT_CATEGORIES, newValue -> {
                    log.info("Audit disabled_transport_categories dynamically updated");
                    auditLogImpl.getFilter().setDisabledTransportCategories(newValue);
                });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_IGNORE_USERS, newValue -> {
                log.info("Audit ignore_users dynamically updated");
                auditLogImpl.getFilter().setIgnoredAuditUsers(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_IGNORE_REQUESTS, newValue -> {
                log.info("Audit ignore_requests dynamically updated");
                auditLogImpl.getFilter().setIgnoredAuditRequests(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.COMPLIANCE_ENABLED, newValue -> {
                log.info("Compliance tracking dynamically {} via cluster setting", newValue ? "enabled" : "disabled");
                auditLogImpl.getComplianceConfig().setEnabled(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.COMPLIANCE_WRITE_METADATA_ONLY, newValue -> {
                log.info("Compliance write_metadata_only dynamically set to {}", newValue);
                auditLogImpl.getComplianceConfig().setWriteMetadataOnly(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.COMPLIANCE_READ_METADATA_ONLY, newValue -> {
                log.info("Compliance read_metadata_only dynamically set to {}", newValue);
                auditLogImpl.getComplianceConfig().setReadMetadataOnly(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.COMPLIANCE_WRITE_LOG_DIFFS, newValue -> {
                log.info("Compliance write_log_diffs dynamically set to {}", newValue);
                auditLogImpl.getComplianceConfig().setLogDiffsForWrite(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.COMPLIANCE_WRITE_WATCHED_INDICES, newValue -> {
                log.info("Compliance write_watched_indices dynamically updated");
                auditLogImpl.getComplianceConfig().setWatchedWriteIndices(newValue);
            });
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.COMPLIANCE_READ_WATCHED_FIELDS, newValue -> {
                log.info("Compliance read_watched_fields dynamically updated");
                auditLogImpl.getComplianceConfig().setWatchedReadFields(newValue);
            });

            // Wire body logging exclusions dynamic setting (action groups already parsed above)
            final AuditConfig.Filter auditFilter = auditLogImpl.getFilter();
            auditFilter.setActionGroups(actionGroups);
            auditFilter.setBodyLoggingExclusions(initialExclusions);

            // Register dynamic consumer for runtime updates
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_BODY_LOGGING_EXCLUSIONS, newValue -> {
                log.info("Audit body_logging_exclusions dynamically updated to {}", newValue);
                auditLogImpl.setNodeBodyLoggingExclusions(newValue);
                AuditConfig.Filter currentFilter = auditLogImpl.getFilter();
                if (currentFilter != null) {
                    currentFilter.setBodyLoggingExclusions(newValue);
                }
            });
        } else {
            if (!standaloneEnabled && auditType != null) {
                log.info(
                    "Audit type '{}' is configured but standalone audit is not enabled. "
                        + "Set '{}' to true to enable audit logging in non-FGAC modes.",
                    auditType,
                    ConfigConstants.SECURITY_AUDIT_ENABLE_STANDALONE
                );
            }
            auditLog = new NullAuditLog();
        }
    }

    private void warnIfAuthCategoriesEnabled(Settings settings) {
        AuditConfig.Filter filter = AuditConfig.Filter.from(settings);
        Set<AuditCategory> enabledAuthOnly = new HashSet<>(AuditCategory.AUTH_ONLY_CATEGORIES);
        enabledAuthOnly.removeAll(filter.getDisabledCategories());
        enabledAuthOnly.removeAll(filter.getDisabledRestCategories());
        enabledAuthOnly.removeAll(filter.getDisabledTransportCategories());
        if (!enabledAuthOnly.isEmpty()) {
            log.warn(
                "Auth-related audit categories {} are enabled but will not produce events " + "as no authentication layer is active.",
                enabledAuthOnly
            );
        }
    }

    /**
     * Parses action groups from opensearch.yml settings.
     * Delegates to {@link AuditConfig.Filter#parseActionGroupsFromSettings(Settings)}.
     */
    private static Map<String, List<String>> parseActionGroups(Settings settings) {
        return AuditConfig.Filter.parseActionGroupsFromSettings(settings);
    }

    private static boolean isDisabled(final Settings settings) {
        return settings.getAsBoolean(ConfigConstants.SECURITY_DISABLED, false);
    }

    /**
     * Extracts the static prefix from the configured audit index name pattern.
     * The index setting uses Joda date format where literal text is enclosed in single quotes
     * (e.g., {@code 'security-auditlog-'YYYY.MM.dd}). This method extracts the literal prefix
     * so the self-loop guard can skip audit writes to the audit index itself.
     * Also checks the datastream name as a fallback.
     */
    public static String getAuditIndexPrefix(Settings settings) {
        String indexPattern = settings.get(
            ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_INDEX,
            "'security-auditlog-'YYYY.MM.dd"
        );

        // Extract literal prefix from Joda pattern: text between first pair of single quotes
        if (indexPattern.startsWith("'")) {
            int endQuote = indexPattern.indexOf("'", 1);
            if (endQuote > 1) {
                return indexPattern.substring(1, endQuote);
            }
        }

        // No quotes — check if it's the datastream name setting
        String dataStreamName = settings.get(
            ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_DATASTREAM_NAME,
            null
        );
        if (dataStreamName != null) {
            return dataStreamName;
        }

        // Fallback: use the raw pattern as prefix (handles plain index names)
        return indexPattern;
    }

    private static boolean useClusterStateToInitSecurityConfig(final Settings settings) {
        return settings.getAsBoolean(SECURITY_ALLOW_DEFAULT_INIT_USE_CLUSTER_STATE, false);
    }

    /**
     * SSL Cert Reload will be enabled only if security is not disabled and not in we are not using sslOnly mode.
     * @param settings Elastic configuration settings
     * @return true if ssl cert reload is enabled else false
     */
    private static boolean isSslCertReloadEnabled(final Settings settings) {
        return settings.getAsBoolean(SECURITY_SSL_CERT_RELOAD_ENABLED, false);
    }

    private boolean sslCertificatesHotReloadEnabled(final Settings settings) {
        return settings.getAsBoolean(SECURITY_SSL_CERTIFICATES_HOT_RELOAD_ENABLED, false);
    }

    static void validateFipsMode(final Settings settings) {
        validateFipsMode(settings, FipsMode.isEnabled(), CryptoServicesRegistrar::isInApprovedOnlyMode);
    }

    static void validateFipsMode(final Settings settings, final boolean isFipsMode, final BooleanSupplier isInApprovedOnlyMode) {
        if (isFipsMode) {
            List<String> violations = new ArrayList<>();

            if (!isInApprovedOnlyMode.getAsBoolean()) {
                violations.add(
                    "BCFIPS security provider is not running in FIPS approved-only mode. Ensure cluster is starting with '-Dorg.bouncycastle.fips.approved_only=true'"
                );
            }

            String hashingAlgorithm = PasswordHasherFactory.ALGORITHM.get(settings);
            if (!PasswordHasherFactory.PBKDF2.equalsIgnoreCase(hashingAlgorithm)) {
                violations.add(
                    "Password hashing algorithm is set to '"
                        + hashingAlgorithm
                        + "'. Only PBKDF2 is allowed in FIPS mode. Set '"
                        + PasswordHasherFactory.ALGORITHM.getKey()
                        + "' to 'pbkdf2'. Note: changing the hashing algorithm requires all existing passwords to be rehashed."
                );
            }

            // A configured minimum below that floor would let the API accept passwords the hasher then refuses at runtime.
            final int minPasswordLength = settings.getAsInt(ConfigConstants.SECURITY_RESTAPI_PASSWORD_MIN_LENGTH, -1);
            if (minPasswordLength >= 0 && minPasswordLength < PasswordValidator.FIPS_MIN_PASSWORD_LENGTH) {
                violations.add(
                    "Password minimum length '%s' is set to %d, but FIPS mode requires at least %d characters because shorter passwords cannot be hashed with PBKDF2."
                        .formatted(
                            ConfigConstants.SECURITY_RESTAPI_PASSWORD_MIN_LENGTH,
                            minPasswordLength,
                            PasswordValidator.FIPS_MIN_PASSWORD_LENGTH
                        )
                );
            }

            final int pbkdf2Length = PasswordHasherFactory.PBKDF2_LENGTH.get(settings);
            if (pbkdf2Length < PasswordHasherFactory.FIPS_MIN_PBKDF2_LENGTH) {
                violations.add(
                    "PBKDF2 key length '%s' is set to %d bits, but FIPS mode requires at least %d bits (NIST SP 800-132).".formatted(
                        PasswordHasherFactory.PBKDF2_LENGTH.getKey(),
                        pbkdf2Length,
                        PasswordHasherFactory.FIPS_MIN_PBKDF2_LENGTH
                    )
                );
            }

            final int pbkdf2Iterations = PasswordHasherFactory.PBKDF2_ITERATIONS.get(settings);
            if (pbkdf2Iterations < PasswordHasherFactory.FIPS_MIN_PBKDF2_ITERATIONS) {
                violations.add(
                    "PBKDF2 iteration count '%s' is set to %d, but FIPS mode requires at least %d, the minimum that NIST SP 800-132 recommends."
                        .formatted(
                            PasswordHasherFactory.PBKDF2_ITERATIONS.getKey(),
                            pbkdf2Iterations,
                            PasswordHasherFactory.FIPS_MIN_PBKDF2_ITERATIONS
                        )
                );
            }

            if (!violations.isEmpty()) {
                throw new IllegalStateException(
                    "FIPS mode is enabled (OPENSEARCH_FIPS_MODE=true) but the following configuration issues were found:\n- "
                        + String.join("\n- ", violations)
                );
            }
        }
    }

    public OpenSearchSecurityPlugin(final Settings settings, final Path configPath) {
        super(settings, configPath, isDisabled(settings));

        this.pluginSettings = settings;
        this.dynamicConfigSecrets = new DynamicConfigSecrets(settings);
        disabled = isDisabled(settings);
        sslCertReloadEnabled = isSslCertReloadEnabled(settings);

        // dynamic settings
        transportPassiveAuthSetting = new TransportPassiveAuthSetting(settings);
        resourceSharingEnabledSetting = new ResourceSharingFeatureFlagSetting(settings, resourcePluginInfo); // not filtered
        resourceSharingProtectedResourceTypesSetting = new ResourceSharingProtectedResourcesSetting(settings, resourcePluginInfo); // not
                                                                                                                                   // filtered
        dashboardsUrlSetting = new DashboardsUrlSetting(settings);
        resourcePluginInfo.setProtectedTypesSetting(resourceSharingProtectedResourceTypesSetting);

        if (disabled) {
            this.sslCertReloadEnabled = false;
            log.warn(
                "OpenSearch Security plugin installed but disabled. This can expose your configuration (including passwords) to the public."
            );
            return;
        }

        if (settings.hasValue(SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_PROTOCOLS)) {
            verifyTLSVersion(
                SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_PROTOCOLS,
                settings.getAsList(SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_PROTOCOLS)
            );
        }

        if (settings.hasValue(SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_PROTOCOLS)) {
            verifyTLSVersion(
                SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_PROTOCOLS,
                settings.getAsList(SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_PROTOCOLS)
            );
        }

        if (sslConfig.isSslOnlyMode()) {
            this.sslCertReloadEnabled = false;
            log.warn("OpenSearch Security plugin run in ssl only mode. No authentication or authorization is performed");
            return;
        }

        demoCertHashes.add("54a92508de7a39d06242a0ffbf59414d7eb478633c719e6af03938daf6de8a1a");
        demoCertHashes.add("742e4659c79d7cad89ea86aab70aea490f23bbfc7e72abd5f0a5d3fb4c84d212");
        demoCertHashes.add("db1264612891406639ecd25c894f256b7c5a6b7e1d9054cbe37b77acd2ddd913");
        demoCertHashes.add("2a5398e20fcb851ec30aa141f37233ee91a802683415be2945c3c312c65c97cf");
        demoCertHashes.add("33129547ce617f784c04e965104b2c671cce9e794d1c64c7efe58c77026246ae");
        demoCertHashes.add("c4af0297cc75546e1905bdfe3934a950161eee11173d979ce929f086fdf9794d");
        demoCertHashes.add("7a355f42c90e7543a267fbe3976c02f619036f5a34ce712995a22b342d83c3ce");
        demoCertHashes.add("a9b5eca1399ec8518081c0d4a21a34eec4589087ce64c04fb01a488f9ad8edc9");

        // new certs 04/2018
        demoCertHashes.add("d14aefe70a592d7a29e14f3ff89c3d0070c99e87d21776aa07d333ee877e758f");
        demoCertHashes.add("54a70016e0837a2b0c5658d1032d7ca32e432c62c55f01a2bf5adcb69a0a7ba9");
        demoCertHashes.add("bdc141ab2272c779d0f242b79063152c49e1b06a2af05e0fd90d505f2b44d5f5");
        demoCertHashes.add("3e839e2b059036a99ee4f742814995f2fb0ced7e9d68a47851f43a3c630b5324");
        demoCertHashes.add("9b13661c073d864c28ad7b13eda67dcb6cbc2f04d116adc7c817c20b4c7ed361");

        // new certs 08/2023 - added IPv6 loopback to node certificate
        demoCertHashes.add("069beaf566b9cf631e3676b82da8c60a191c4d4ab2832ad18efe3a5bd2a875d6"); // kirk
        demoCertHashes.add("25e34a9a5d4f1dceed1666eb624397bf3fe5787a7133cd32838ace0381bce1f7"); // kirk-key
        demoCertHashes.add("dd3cf88e72e9e1a803bd12f4bafb4f29e642110db26c39ed5f2ef2e9351bc61c"); // esnode
        demoCertHashes.add("ba9c5a61065f7f6115188128ffbdaa18fca34562b78b811f082439e2bef1d282"); // esnode-key
        demoCertHashes.add("9948688bc4c7a198f2a0db1d91f4f54499b8626902d03361b6d43e822d3691e4"); // root-ca

        // updates certs with renewed root-ca (02-2024)
        demoCertHashes.add("a3556d6bb61f7bd63cb19b1c8d0078d30c12739dedb0455c5792ac8627782042"); // kirk
        demoCertHashes.add("a2ce3f577a5031398c1b4f58761444d837b031d0aff7614f8b9b5e4a9d59dbd1"); // esnode
        demoCertHashes.add("cd708e8dc707ae065f7ad8582979764b497f062e273d478054ab2f49c5469c6"); // root-ca

        // updates correct sha256sum
        demoCertHashes.add("a3556d6bb61f7bd63cb19b1c8d0078d30c12739dedb0455c5792ac8627782042"); // kirk
        demoCertHashes.add("25e34a9a5d4f1dceed1666eb624397bf3fe5787a7133cd32838ace0381bce1f7"); // kirk-key
        demoCertHashes.add("a2ce3f577a5031398c1b4f58761444d837b031d0aff7614f8b9b5e4a9d59dbd1"); // esnode
        demoCertHashes.add("ba9c5a61065f7f6115188128ffbdaa18fca34562b78b811f082439e2bef1d282"); // esnode-key
        demoCertHashes.add("bcd708e8dc707ae065f7ad8582979764b497f062e273d478054ab2f49c5469c6"); // root-ca

        final String advancedModulesEnabledKey = ConfigConstants.SECURITY_ADVANCED_MODULES_ENABLED;
        if (settings.hasValue(advancedModulesEnabledKey)) {
            deprecationLogger.deprecate("Setting {} is ignored.", advancedModulesEnabledKey);
        }

        checkForDeprecatedSetting(
            settings,
            SECURITY_UNSUPPORTED_RESTAPI_ALLOW_SECURITYCONFIG_MODIFICATION,
            ENDPOINTS_WITH_PERMISSIONS.get(Endpoint.CONFIG).build(SECURITY_CONFIG_UPDATE) + " permission"
        );

        log.info("Clustername: {}", settings.get("cluster.name", "opensearch"));

        if (!sslConfig.transportEnabled() && !sslConfig.isSslOnlyMode()) {
            throw new IllegalStateException(SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED + " must be set to 'true'");
        }

        if (!client) {
            final List<Path> filesWithWrongPermissions = AccessController.doPrivileged(() -> {
                final Path confPath = new Environment(settings, configPath).configDir().toAbsolutePath();
                if (Files.isDirectory(confPath)) {
                    try (Stream<Path> s = Files.walk(confPath)) {
                        return s.distinct().filter(p -> checkFilePermissions(p)).collect(Collectors.toList());
                    } catch (Exception e) {
                        log.error(e.toString());
                        return null;
                    }
                }

                return Collections.emptyList();
            });

            if (filesWithWrongPermissions != null && filesWithWrongPermissions.size() > 0) {
                for (final Path p : filesWithWrongPermissions) {
                    if (Files.isDirectory(p)) {
                        log.warn("Directory {} has insecure file permissions (should be 0700)", p);
                    } else {
                        log.warn("File {} has insecure file permissions (should be 0600)", p);
                    }
                }
            }
        }

        try {
            String maskingAlgorithmDefault = settings.get(ConfigConstants.SECURITY_MASKED_FIELDS_ALGORITHM_DEFAULT);
            if (StringUtils.isNotEmpty(maskingAlgorithmDefault) && !BLAKE2B_LEGACY_DEFAULT.equalsIgnoreCase(maskingAlgorithmDefault)) {
                MessageDigest.getInstance(maskingAlgorithmDefault);
            }
        } catch (Exception ex) {
            throw new OpenSearchSecurityException(
                "JVM does not support algorithm for {}",
                ex,
                ConfigConstants.SECURITY_MASKED_FIELDS_ALGORITHM_DEFAULT
            );
        }

        validateFipsMode(settings);

        if (!client && !settings.getAsBoolean(ConfigConstants.SECURITY_ALLOW_UNSAFE_DEMOCERTIFICATES, false)) {
            // check for demo certificates
            final List<String> files = AccessController.doPrivileged(() -> {
                final Path confPath = new Environment(settings, configPath).configDir().toAbsolutePath();
                if (Files.isDirectory(confPath, LinkOption.NOFOLLOW_LINKS)) {
                    try (Stream<Path> s = Files.walk(confPath)) {
                        return s.distinct().map(p -> sha256(p)).collect(Collectors.toList());
                    } catch (Exception e) {
                        log.error(e.toString());
                        return null;
                    }
                }

                return Collections.emptyList();
            });

            if (files != null) {
                demoCertHashes.retainAll(files);
                if (!demoCertHashes.isEmpty()) {
                    log.error(
                        "Demo certificates found but " + ConfigConstants.SECURITY_ALLOW_UNSAFE_DEMOCERTIFICATES + " is set to false."
                    );
                    throw new RuntimeException("Demo certificates found " + demoCertHashes);
                }
            } else {
                throw new RuntimeException("Unable to look for demo certificates");
            }

        }

        Salt.warnIfDefaultComplianceSalt(settings);

        // TODO: Uncomment for 4.0 - enforce that the default compliance salt is not used outside of demo configuration
        // Salt.validateSaltSettings(settings);
    }

    private void verifyTLSVersion(final String settings, final List<String> configuredProtocols) {
        for (final var tls : configuredProtocols) {
            if (tls.equalsIgnoreCase("TLSv1") || tls.equalsIgnoreCase("TLSv1.1")) {
                deprecationLogger.deprecate(
                    settings,
                    "The '{}' setting contains {} protocol version which was deprecated since 2021 (RFC 8996). "
                        + "Support for it will be removed in the next major release.",
                    settings,
                    tls
                );
            }
        }
    }

    private String sha256(Path p) {

        if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
            return "";
        }

        if (!Files.isReadable(p)) {
            log.debug("Unreadable file " + p + " found");
            return "";
        }

        try {
            MessageDigest digester = MessageDigest.getInstance("SHA256");
            final String hash = Hex.toHexString(digester.digest(Files.readAllBytes(p)));
            log.debug(hash + " :: " + p);
            return hash;
        } catch (Exception e) {
            throw new OpenSearchSecurityException("Unable to digest file " + p, e);
        }
    }

    /**
     * Checks whether the file or directory at the given path has permissions that are too permissive.
     * <p>
     * Symlinks are followed so that the permissions of the file that will actually be read are the ones
     * being validated. Inspecting the link itself is pointless: on Linux a symlink's own permissions are
     * always 0777 and cannot be changed, so checking them reports a warning for every symlink. This matters
     * for Kubernetes-style deployments, where mounted secrets are exposed as symlinks into a versioned
     * directory.
     * <p>
     * Package-private so that {@code OpenSearchSecurityPluginFilePermissionsTest} can exercise it directly.
     *
     * @return true if the permissions are too permissive, false otherwise or if they cannot be determined
     */
    boolean checkFilePermissions(final Path p) {

        if (p == null) {
            return false;
        }

        Set<PosixFilePermission> perms;

        try {
            perms = Files.getPosixFilePermissions(p);
        } catch (Exception e) {
            if (log.isDebugEnabled()) {
                log.debug("Cannot determine posix file permissions for {} due to {}", p, e);
            }
            // ignore, can happen on windows or for a dangling symlink
            return false;
        }

        if (Files.isDirectory(p)) {
            if (perms.contains(PosixFilePermission.OTHERS_EXECUTE)) {
                // no x for others must be set
                return true;
            }
        } else {
            if (perms.contains(PosixFilePermission.OWNER_EXECUTE)
                || perms.contains(PosixFilePermission.GROUP_EXECUTE)
                || perms.contains(PosixFilePermission.OTHERS_EXECUTE)) {
                // no x must be set
                return true;
            }
        }

        if (perms.contains(PosixFilePermission.OTHERS_READ) || perms.contains(PosixFilePermission.OTHERS_WRITE)) {
            // no permissions for "others" allowed
            return true;
        }

        // if (perms.contains(PosixFilePermission.GROUP_READ) || perms.contains(PosixFilePermission.GROUP_WRITE)) {
        // // no permissions for "group" allowed
        // return true;
        // }

        return false;
    }

    @Override
    public List<RestHandler> getRestHandlers(
        Settings settings,
        RestController restController,
        ClusterSettings clusterSettings,
        IndexScopedSettings indexScopedSettings,
        SettingsFilter settingsFilter,
        IndexNameExpressionResolver indexNameExpressionResolver,
        Supplier<DiscoveryNodes> nodesInCluster
    ) {

        final List<RestHandler> handlers = new ArrayList<RestHandler>(1);

        if (!client && !disabled) {

            handlers.addAll(
                super.getRestHandlers(
                    settings,
                    restController,
                    clusterSettings,
                    indexScopedSettings,
                    settingsFilter,
                    indexNameExpressionResolver,
                    nodesInCluster
                )
            );

            // FGAC enabled == not sslOnly
            if (!sslConfig.isSslOnlyMode()) {
                handlers.add(
                    new SecurityInfoAction(
                        settings,
                        restController,
                        Objects.requireNonNull(privilegesConfiguration),
                        Objects.requireNonNull(threadPool)
                    )
                );
                handlers.add(
                    new SecurityHealthAction(
                        settings,
                        restController,
                        Objects.requireNonNull(backendRegistry),
                        Objects.requireNonNull(privilegesConfiguration)
                    )
                );
                handlers.add(
                    new DashboardsInfoAction(
                        Objects.requireNonNull(privilegesConfiguration),
                        Objects.requireNonNull(cr),
                        Objects.requireNonNull(threadPool),
                        resourceSharingEnabledSetting
                    )
                );
                handlers.add(
                    new TenantInfoAction(
                        settings,
                        restController,
                        Objects.requireNonNull(privilegesConfiguration),
                        Objects.requireNonNull(threadPool),
                        Objects.requireNonNull(cs),
                        Objects.requireNonNull(adminDns),
                        Objects.requireNonNull(cr)
                    )
                );
                handlers.add(
                    new SecurityConfigUpdateAction(
                        settings,
                        restController,
                        Objects.requireNonNull(threadPool),
                        adminDns,
                        configPath,
                        principalExtractor
                    )
                );
                handlers.add(
                    new SecurityWhoAmIAction(
                        settings,
                        restController,
                        Objects.requireNonNull(threadPool),
                        adminDns,
                        configPath,
                        principalExtractor
                    )
                );
                handlers.add(new CreateOnBehalfOfTokenAction(tokenManager));
                handlers.add(
                    new ApiTokenAction(
                        Objects.requireNonNull(threadPool),
                        cr,
                        privilegesConfiguration,
                        settings,
                        adminDns,
                        auditLog,
                        configPath,
                        principalExtractor,
                        apiTokenRepository,
                        cs,
                        indexNameExpressionResolver,
                        roleMapper
                    )
                );
                handlers.addAll(
                    SecurityRestApiActions.getHandler(
                        settings,
                        configPath,
                        restController,
                        localClient,
                        adminDns,
                        cr,
                        cs,
                        principalExtractor,
                        roleMapper,
                        privilegesConfiguration,
                        threadPool,
                        Objects.requireNonNull(auditLog),
                        sslSettingsManager,
                        Objects.requireNonNull(userService),
                        sslCertReloadEnabled,
                        passwordHasher,
                        rsIndexHandler,
                        resourcePluginInfo,
                        apiTokenRepository,
                        rolePermissionValidator,
                        registeredActions
                    )
                );

                // Resource sharing API to update sharing info
                handlers.add(
                    new ShareRestAction(resourcePluginInfo, resourceSharingEnabledSetting, resourceSharingProtectedResourceTypesSetting)
                );
                handlers.add(new ResourceTypesRestAction(resourcePluginInfo, resourceSharingEnabledSetting));
                handlers.add(
                    new AccessibleResourcesRestAction(
                        resourceAccessHandler,
                        resourcePluginInfo,
                        resourceSharingEnabledSetting,
                        resourceSharingProtectedResourceTypesSetting
                    )
                );

            }
            log.debug("Added {} rest handler(s)", handlers.size());
        }

        return handlers;
    }

    @Override
    public UnaryOperator<RestHandler> getRestHandlerWrapper(final ThreadContext threadContext, Set<RestHeaderDefinition> headersToCopy) {

        if (client || disabled || sslConfig.isSslOnlyMode()) {
            return (rh) -> new RestHandler() {
                @Override
                public void handleRequest(RestRequest request, RestChannel channel, NodeClient client) throws Exception {
                    // Store remote address in ThreadContext so AuditActionFilter can read it
                    InetSocketAddress remoteAddress = request.getHttpChannel().getRemoteAddress();
                    if (remoteAddress != null) {
                        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS, new TransportAddress(remoteAddress));
                    }

                    // Extract client cert principal (CN/SAN) when mTLS is configured
                    SslHandler sslHandler = request.getHttpChannel().get("ssl_http", SslHandler.class).orElse(null);
                    if (sslHandler != null) {
                        SSLEngine engine = sslHandler.engine();
                        if (engine.getNeedClientAuth() || engine.getWantClientAuth()) {
                            try {
                                Certificate[] certs = engine.getSession().getPeerCertificates();
                                if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                                    String principal = new DefaultPrincipalExtractor().extractPrincipal(
                                        (X509Certificate) certs[0],
                                        PrincipalExtractor.Type.HTTP
                                    );
                                    if (principal != null) {
                                        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_PRINCIPAL, principal);
                                    }
                                }
                            } catch (Exception e) {
                                long now = System.currentTimeMillis();
                                if (now - lastCertWarnTime.get() > CERT_WARN_INTERVAL_MS) {
                                    lastCertWarnTime.set(now);
                                    log.warn(
                                        "Failed to extract client certificate identity: {}. "
                                            + "Audit events will have no effective_user. "
                                            + "Enable DEBUG logging for full stack trace.",
                                        e.getMessage()
                                    );
                                } else if (log.isDebugEnabled()) {
                                    log.debug("Failed to extract client certificate identity", e);
                                }
                            }
                        }
                    }

                    // Store REST headers in ThreadContext for audit logging
                    Map<String, List<String>> headers = request.getHeaders();
                    if (headers != null && !headers.isEmpty()) {
                        threadContext.putTransient(ConfigConstants.SECURITY_AUDIT_REST_HEADERS, headers);
                    }

                    rh.handleRequest(request, channel, client);
                }

                @Override
                public boolean allowSystemIndexAccessByDefault() {
                    return rh.allowSystemIndexAccessByDefault();
                }
            };
        }

        return (rh) -> securityRestHandler.wrap(rh, adminDns, headersToCopy);
    }

    @Override
    public List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> getActions() {
        List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> actions = new ArrayList<>(1);
        if (!disabled && !sslConfig.isSslOnlyMode()) {
            actions.add(new ActionHandler<>(ConfigUpdateAction.INSTANCE, TransportConfigUpdateAction.class));
            actions.add(new ActionHandler<>(SecurityConfigWriteAction.INSTANCE, TransportSecurityConfigWriteAction.class));
            actions.add(new ActionHandler<>(ApiTokenUpdateAction.INSTANCE, ApiTokenUpdateAction.TransportAction.class));
            // external storage does not support reload and does not provide SSL certs info
            if (!ExternalSecurityKeyStore.hasExternalSslContext(settings)) {
                actions.add(new ActionHandler<>(CertificatesActionType.INSTANCE, TransportCertificatesInfoNodesAction.class));
            }
            actions.add(new ActionHandler<>(WhoAmIAction.INSTANCE, TransportWhoAmIAction.class));

            // transport action to handle sharing info update
            actions.add(new ActionHandler<>(ShareAction.INSTANCE, ShareTransportAction.class));
        }
        return actions;
    }

    @Override
    public void onIndexModule(IndexModule indexModule) {
        // called for every index!

        if (!disabled && !client && !sslConfig.isSslOnlyMode()) {
            log.debug("Handle auditLog {} for onIndexModule() of index {}", auditLog.getClass(), indexModule.getIndex().getName());

            final ComplianceIndexingOperationListener ciol = new ComplianceIndexingOperationListenerImpl(auditLog, threadPool);
            indexModule.addIndexOperationListener(ciol);

            indexModule.setReaderWrapper(
                indexService -> new SecurityFlsDlsIndexSearcherWrapper(
                    indexService,
                    settings,
                    adminDns,
                    cs,
                    auditLog,
                    ciol,
                    privilegesConfiguration,
                    roleMapper,
                    dlsFlsBaseContext::config,
                    dlsFlsBaseContext
                )
            );

            // Listening on POST and DELETE operations in resource indices
            ResourceIndexListener resourceIndexListener = new ResourceIndexListener(
                threadPool,
                localClient,
                resourcePluginInfo,
                resourceSharingEnabledSetting
            );
            Set<String> resourceIndices = resourcePluginInfo.getResourceIndices();
            if (resourceIndices.contains(indexModule.getIndex().getName())) {
                indexModule.addIndexOperationListener(resourceIndexListener);
                log.info("Security plugin started listening to operations on resource-index {}", indexModule.getIndex().getName());
            }

            indexModule.forceQueryCacheProvider((indexSettings, nodeCache) -> new QueryCache() {

                @Override
                public Index index() {
                    return indexSettings.getIndex();
                }

                @Override
                public void close() throws OpenSearchException {
                    clear("close");
                }

                @Override
                public void clear(String reason) {
                    nodeCache.clearIndex(index().getName());
                }

                @Override
                public Weight doCache(Weight weight, QueryCachingPolicy policy) {
                    try {
                        if (dlsFlsValve.hasFlsOrFieldMasking(index().getName())) {
                            // Do not cache
                            return weight;
                        } else {
                            return nodeCache.doCache(weight, policy);
                        }
                    } catch (PrivilegesEvaluationException e) {
                        log.error("Error while evaluating FLS configuration", e);
                        // We fall back to no caching
                        return weight;
                    }
                }
            });

            indexModule.addSearchOperationListener(new GuardedSearchOperationWrapper() {

                @Override
                public void onPreQueryPhase(SearchContext context) {
                    dlsFlsValve.handleSearchContext(context, threadPool);
                }

                @Override
                public void onNewReaderContext(ReaderContext readerContext) {
                    final boolean localClusterNodeRequest = HeaderHelper.isLocalClusterNodeRequest(threadPool.getThreadContext());
                    if (Origin.LOCAL.toString()
                        .equals(threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN))
                        && (localClusterNodeRequest || HeaderHelper.isDirectRequest(threadPool.getThreadContext()))

                    ) {
                        readerContext.putInContext("_opendistro_security_scroll_auth_local", Boolean.TRUE);
                    } else {
                        readerContext.putInContext(
                            "_opendistro_security_scroll_auth",
                            threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER)
                        );
                    }
                }

                @Override
                public void onNewScrollContext(ReaderContext readerContext) {
                    final boolean localClusterNodeRequest = HeaderHelper.isLocalClusterNodeRequest(threadPool.getThreadContext());
                    if (Origin.LOCAL.toString()
                        .equals(threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN))
                        && (localClusterNodeRequest || HeaderHelper.isDirectRequest(threadPool.getThreadContext()))

                    ) {
                        readerContext.putInContext("_opendistro_security_scroll_auth_local", Boolean.TRUE);
                    } else {
                        readerContext.putInContext(
                            "_opendistro_security_scroll_auth",
                            threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER)
                        );
                    }
                }

                @Override
                public void validateReaderContext(ReaderContext readerContext, TransportRequest transportRequest) {
                    if (transportRequest instanceof InternalScrollSearchRequest) {
                        final Object _isLocal = readerContext.getFromContext("_opendistro_security_scroll_auth_local");
                        final Object _user = readerContext.getFromContext("_opendistro_security_scroll_auth");
                        if (_user != null && (_user instanceof User)) {
                            final User scrollUser = (User) _user;
                            final User currentUser = threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
                            if (!scrollUser.equals(currentUser)) {
                                auditLog.logMissingPrivileges(SearchScrollAction.NAME, transportRequest, null);
                                log.error("Wrong user {} in reader context, expected {}", scrollUser, currentUser);
                                throw new OpenSearchSecurityException("Wrong user in reader context", RestStatus.FORBIDDEN);
                            }
                        } else if (_isLocal != Boolean.TRUE) {
                            auditLog.logMissingPrivileges(SearchScrollAction.NAME, transportRequest, null);
                            throw new OpenSearchSecurityException("No user in reader context", RestStatus.FORBIDDEN);
                        }
                    }
                }

                @Override
                public void onQueryPhase(SearchContext searchContext, long tookInNanos) {
                    QuerySearchResult queryResult = searchContext.queryResult();
                    assert queryResult != null;
                    if (!queryResult.hasAggs()) {
                        return;
                    }

                    try {
                        if (dlsFlsValve.hasFieldMasking(indexModule.getIndex().getName())) {
                            dlsFlsValve.onQueryPhase(queryResult);
                        }
                    } catch (PrivilegesEvaluationException e) {
                        log.error("Error while evaluating field masking config", e);
                        // It is safe to call the code nevertheless, as this code does not enforce any privileges.
                        // Rather, it performs some fixes to keep aggregations happy after field masking has been
                        // applied. If no field masking has been applied, this should be a no-op.
                        dlsFlsValve.onQueryPhase(queryResult);
                    }
                }
            }.toListener());

            indexModule.addIndexEventListener(cr);
        } else if ((disabled || sslConfig.isSslOnlyMode()) && !client && auditLog != null && !(auditLog instanceof NullAuditLog)) {
            // Non-FGAC mode (SSL-only or disabled): register compliance listener for standalone audit
            final ComplianceIndexingOperationListener ciol = new ComplianceIndexingOperationListenerImpl(auditLog, threadPool);
            indexModule.addIndexOperationListener(ciol);

            // Compliance read tracking — lightweight reader wrapper (no DLS/FLS)
            // Also sets IndexService on ciol so write_log_diffs can retrieve original docs
            indexModule.setReaderWrapper(indexService -> {
                ciol.setIs(indexService);
                return new ComplianceReadIndexSearcherWrapper(indexService, threadPool, cs, auditLog);
            });
        }
    }

    @Override
    public List<ActionFilter> getActionFilters() {
        List<ActionFilter> filters = new ArrayList<>(1);
        if (!client && !disabled && !sslConfig.isSslOnlyMode()) {
            filters.add(Objects.requireNonNull(sf));

            // !(auditLog instanceof NullAuditLog) prevents registering AuditActionFilter when there's no real sink to send events to. No
            // point intercepting every request just to discard the message.
        } else if (!client && auditLog != null && !(auditLog instanceof NullAuditLog)) {
            filters.add(
                new AuditActionFilter(
                    auditLog,
                    cs,
                    threadPool,
                    ((AbstractAuditLog) auditLog).getFilter(),
                    getAuditIndexPrefix(pluginSettings)
                )
            );
        }
        return filters;
    }

    @Override
    public List<TransportInterceptor> getTransportInterceptors(NamedWriteableRegistry namedWriteableRegistry, ThreadContext threadContext) {
        List<TransportInterceptor> interceptors = new ArrayList<TransportInterceptor>(1);

        // Audit transport interceptor — non-FGAC modes only (SSL-only, disabled)
        // FGAC audits through SecurityFilter; adding transport audit to FGAC is a separate effort
        if (!client && (disabled || sslConfig.isSslOnlyMode()) && auditLog != null && !(auditLog instanceof NullAuditLog)) {
            interceptors.add(
                new AuditTransportInterceptor(
                    auditLog,
                    cs,
                    threadPool,
                    ((AbstractAuditLog) auditLog).getFilter(),
                    getAuditIndexPrefix(pluginSettings)
                )
            );
        }

        if (!client && !disabled && !sslConfig.isSslOnlyMode()) {
            interceptors.add(new TransportInterceptor() {

                @Override
                public <T extends TransportRequest> TransportRequestHandler<T> interceptHandler(
                    String action,
                    String executor,
                    boolean forceExecution,
                    TransportRequestHandler<T> actualHandler
                ) {

                    return new TransportRequestHandler<T>() {

                        @Override
                        public void messageReceived(T request, TransportChannel channel, Task task) throws Exception {
                            si.getHandler(action, actualHandler).messageReceived(request, channel, task);
                        }
                    };

                }

                @Override
                public AsyncSender interceptSender(AsyncSender sender) {

                    return new AsyncSender() {

                        @Override
                        public <T extends TransportResponse> void sendRequest(
                            Connection connection,
                            String action,
                            TransportRequest request,
                            TransportRequestOptions options,
                            TransportResponseHandler<T> handler
                        ) {
                            si.sendRequestDecorate(sender, connection, action, request, options, handler, localNode.get());
                        }
                    };
                }
            });
        }

        return interceptors;
    }

    @Override
    public Map<String, Supplier<Transport>> getSecureTransports(
        Settings settings,
        ThreadPool threadPool,
        PageCacheRecycler pageCacheRecycler,
        CircuitBreakerService circuitBreakerService,
        NamedWriteableRegistry namedWriteableRegistry,
        NetworkService networkService,
        SecureTransportSettingsProvider secureTransportSettingsProvider,
        Tracer tracer
    ) {
        Map<String, Supplier<Transport>> transports = new HashMap<String, Supplier<Transport>>();

        if (sslConfig.isSslOnlyMode()) {
            return super.getSecureTransports(
                settings,
                threadPool,
                pageCacheRecycler,
                circuitBreakerService,
                namedWriteableRegistry,
                networkService,
                secureTransportSettingsProvider,
                tracer
            );
        }

        if (sslConfig.transportEnabled()) {
            transports.put(
                "org.opensearch.security.ssl.http.netty.SecuritySSLNettyTransport",
                () -> new SecureNetty4Transport(
                    migrateSettings(settings),
                    Version.CURRENT,
                    threadPool,
                    networkService,
                    pageCacheRecycler,
                    namedWriteableRegistry,
                    circuitBreakerService,
                    sharedGroupFactory,
                    secureTransportSettingsProvider,
                    tracer
                )
            );
        }
        return transports;
    }

    @Override
    public Map<String, Supplier<HttpServerTransport>> getSecureHttpTransports(
        Settings settings,
        ThreadPool threadPool,
        BigArrays bigArrays,
        PageCacheRecycler pageCacheRecycler,
        CircuitBreakerService circuitBreakerService,
        NamedXContentRegistry xContentRegistry,
        NetworkService networkService,
        Dispatcher dispatcher,
        ClusterSettings clusterSettings,
        SecureHttpTransportSettingsProvider secureHttpTransportSettingsProvider,
        Tracer tracer
    ) {

        if (sslConfig.isSslOnlyMode()) {
            return super.getSecureHttpTransports(
                settings,
                threadPool,
                bigArrays,
                pageCacheRecycler,
                circuitBreakerService,
                xContentRegistry,
                networkService,
                dispatcher,
                clusterSettings,
                secureHttpTransportSettingsProvider,
                tracer
            );
        }

        if (!disabled) {
            if (!client && sslConfig.httpEnabled()) {

                final ValidatingDispatcher validatingDispatcher = new ValidatingDispatcher(
                    threadPool.getThreadContext(),
                    dispatcher,
                    settings,
                    configPath,
                    evaluateSslExceptionHandler()
                );
                // TODO close odshst
                final SecureNetty4HttpServerTransport odshst = new SecureNetty4HttpServerTransport(
                    migrateSettings(settings),
                    networkService,
                    bigArrays,
                    threadPool,
                    xContentRegistry,
                    validatingDispatcher,
                    clusterSettings,
                    sharedGroupFactory,
                    secureHttpTransportSettingsProvider,
                    tracer
                );

                if (Http3Utils.isHttp3Available() == true && SETTING_HTTP_HTTP3_ENABLED.get(settings).booleanValue() == true) {
                    return Collections.singletonMap(
                        "org.opensearch.security.http.SecurityHttpServerTransport",
                        () -> new Netty4CompositeHttpServerTransport(
                            odshst,
                            new Netty4Http3ServerTransport(
                                migrateSettings(settings),
                                networkService,
                                bigArrays,
                                threadPool,
                                xContentRegistry,
                                validatingDispatcher,
                                clusterSettings,
                                sharedGroupFactory,
                                secureHttpTransportSettingsProvider,
                                tracer
                            )
                        )
                    );
                } else {
                    return Collections.singletonMap("org.opensearch.security.http.SecurityHttpServerTransport", () -> odshst);
                }

            } else if (!client) {
                return Collections.singletonMap(
                    "org.opensearch.security.http.SecurityHttpServerTransport",
                    () -> new NonSslHttpServerTransport(
                        migrateSettings(settings),
                        networkService,
                        bigArrays,
                        threadPool,
                        xContentRegistry,
                        dispatcher,
                        clusterSettings,
                        sharedGroupFactory,
                        secureHttpTransportSettingsProvider,
                        tracer
                    )
                );
            }
        }
        return Collections.emptyMap();
    }

    @Override
    public Collection<Object> createComponents(
        Client localClient,
        ClusterService clusterService,
        ThreadPool threadPool,
        ResourceWatcherService resourceWatcherService,
        ScriptService scriptService,
        NamedXContentRegistry xContentRegistry,
        Environment environment,
        NodeEnvironment nodeEnvironment,
        NamedWriteableRegistry namedWriteableRegistry,
        IndexNameExpressionResolver indexNameExpressionResolver,
        Supplier<RepositoriesService> repositoriesServiceSupplier
    ) {
        sslConfig.registerClusterSettingsChangeListener(clusterService.getClusterSettings());
        if (sslConfig.isSslOnlyMode()) {
            // In SSL-only mode, Security applies no DLS/FLS/field masking, like the DLS/FLS valve and reader wrapper
            readAccessPolicyProvider = ReadAccessPolicyProvider.unrestricted();
            initStandaloneAuditIfEnabled(localClient, threadPool, clusterService, environment);
            return super.createComponents(
                localClient,
                clusterService,
                threadPool,
                resourceWatcherService,
                scriptService,
                xContentRegistry,
                environment,
                nodeEnvironment,
                namedWriteableRegistry,
                indexNameExpressionResolver,
                repositoriesServiceSupplier
            );
        }

        this.threadPool = threadPool;
        this.cs = clusterService;
        this.localClient = localClient;

        final List<Object> components = new ArrayList<Object>();

        if (client || disabled) {
            // Without an active Security plugin, there are no DLS/FLS/field masking restrictions
            readAccessPolicyProvider = ReadAccessPolicyProvider.unrestricted();
            if (disabled) {
                initStandaloneAuditIfEnabled(localClient, threadPool, clusterService, environment);
            }
            return components;
        }

        // Register opensearch dynamic settings
        transportPassiveAuthSetting.registerClusterSettingsChangeListener(clusterService.getClusterSettings());
        resourceSharingEnabledSetting.registerClusterSettingsChangeListener(clusterService.getClusterSettings());
        resourceSharingProtectedResourceTypesSetting.registerClusterSettingsChangeListener(clusterService.getClusterSettings());
        dashboardsUrlSetting.registerClusterSettingsChangeListener(clusterService.getClusterSettings());

        // Make dashboardsUrlSetting available through GuiceHolder for SAML authenticators
        GuiceHolder.setDashboardsUrlSetting(dashboardsUrlSetting);

        final ClusterInfoHolder cih = new ClusterInfoHolder(this.cs.getClusterName().value());
        this.cs.addListener(cih);
        // Transitional, see LegacyRolesClaimFormat: when this node last saw a node that cannot read AES-GCM OBO tokens
        this.cs.addListener(cih.preUpgradeNodeTracker());

        final IndexNameExpressionResolver resolver = new IndexNameExpressionResolver(threadPool.getThreadContext());

        final InterClusterRequestEvaluator interClusterRequestEvaluator = InterClusterRequestEvaluatorFactory.create(settings);
        nodeCertificateEvaluator = interClusterRequestEvaluator;

        UserFactory userFactory = new UserFactory.Caching(settings);

        if (sslConfig.isSslOnlyMode()) {
            auditLog = new NullAuditLog();
        } else {
            AuditLogImpl fgacAuditLogImpl = new AuditLogImpl(
                settings,
                configPath,
                localClient,
                threadPool,
                resolver,
                clusterService,
                environment,
                userFactory
            );

            // Parse action groups and body logging exclusions from opensearch.yml
            // so they persist across security index reloads (onAuditConfigFilterChanged)
            Map<String, List<String>> actionGroups = parseActionGroups(settings);
            fgacAuditLogImpl.setNodeActionGroups(actionGroups);

            List<String> bodyExclusions = SecuritySettings.AUDIT_BODY_LOGGING_EXCLUSIONS.get(settings);
            fgacAuditLogImpl.setNodeBodyLoggingExclusions(bodyExclusions);

            // Register dynamic consumer for runtime updates of body logging exclusions
            clusterService.getClusterSettings().addSettingsUpdateConsumer(SecuritySettings.AUDIT_BODY_LOGGING_EXCLUSIONS, newValue -> {
                log.info("Audit body_logging_exclusions dynamically updated to {}", newValue);
                fgacAuditLogImpl.setNodeBodyLoggingExclusions(newValue);
                AuditConfig.Filter currentFilter = fgacAuditLogImpl.getFilter();
                if (currentFilter != null) {
                    currentFilter.setBodyLoggingExclusions(newValue);
                }
            });

            auditLog = fgacAuditLogImpl;
        }

        sslExceptionHandler = new AuditLogSslExceptionHandler(auditLog);

        adminDns = new AdminDNs(settings);

        cr = ConfigurationRepository.create(settings, this.configPath, threadPool, localClient, clusterService, auditLog);

        this.passwordHasher = PasswordHasherFactory.createPasswordHasher(settings);

        userService = new UserService(cs, cr, passwordHasher, settings, localClient);

        final XFFResolver xffResolver = new XFFResolver(threadPool);
        final PasswordVerificationThrottle passwordVerificationThrottle = new PasswordVerificationThrottle(settings);
        passwordVerificationThrottle.registerClusterSettingsChangeListener(clusterService.getClusterSettings());
        backendRegistry = new BackendRegistry(settings, adminDns, xffResolver, auditLog, threadPool, cih, passwordVerificationThrottle);
        backendRegistry.registerClusterSettingsChangeListener(clusterService.getClusterSettings());
        cr.subscribeOnChange(configMap -> { backendRegistry.invalidateCache(); });

        final CompatConfig compatConfig = new CompatConfig(environment, transportPassiveAuthSetting);

        rsIndexHandler = new ResourceSharingIndexHandler(localClient, threadPool, resourcePluginInfo);

        RoleMapper roleMapper = new RolesInjector.InjectedRoleMapper(
            new ConfigurableRoleMapper(cr, settings),
            threadPool.getThreadContext()
        );
        this.roleMapper = roleMapper;
        // Secure settings are only readable during node construction, so the keystore keys are loaded here.
        final OnBehalfOfKeys oboKeystoreKeys = OnBehalfOfKeys.load(settings, configPath);
        tokenManager = new SecurityTokenManager(cs, threadPool, roleMapper, oboKeystoreKeys);
        apiTokenRepository = new ApiTokenRepository(localClient, clusterService);

        PrivilegesConfiguration privilegesConfiguration = new PrivilegesConfiguration(
            cr,
            new PrivilegesEvaluator.CoreDependencies(
                clusterService,
                clusterService::state,
                localClient,
                roleMapper,
                threadPool,
                threadPool.getThreadContext(),
                auditLog,
                settings,
                resolver,
                cih::getReasonForUnavailability,
                xContentRegistry,
                apiTokenRepository
            )
        );
        this.privilegesConfiguration = privilegesConfiguration;

        dlsFlsBaseContext = new DlsFlsBaseContext(privilegesConfiguration, threadPool.getThreadContext(), adminDns);
        readAccessPolicyProvider = new ReadAccessPolicyProviderImpl(dlsFlsBaseContext);

        if (sslConfig.isSslOnlyMode()) {
            dlsFlsValve = new DlsFlsRequestValve.NoopDlsFlsRequestValve();
        } else {
            dlsFlsValve = new DlsFlsValveImpl(
                settings,
                localClient,
                clusterService,
                xContentRegistry,
                threadPool,
                dlsFlsBaseContext,
                adminDns,
                resourcePluginInfo,
                resourceSharingEnabledSetting
            );
        }

        resourceAccessHandler = new ResourceAccessHandler(threadPool, rsIndexHandler, adminDns, resourcePluginInfo);

        // Assign resource sharing client to each extension
        // Using the non-gated client (i.e. no additional permissions required)
        ResourceSharingClient resourceAccessControlClient = new ResourceAccessControlClient(
            resourceAccessHandler,
            resourcePluginInfo,
            resourceSharingProtectedResourceTypesSetting
        );
        resourcePluginInfo.setResourceSharingClient(resourceAccessControlClient);
        resourcePluginInfo.getResourceSharingExtensions().forEach(extension -> {
            extension.assignResourceSharingClient(resourceAccessControlClient);
        });
        components.add(resourcePluginInfo);
        components.add(resourceAccessHandler);

        resourceAccessEvaluator = new ResourceAccessEvaluator(
            resourcePluginInfo,
            resourceAccessHandler,
            resourceSharingEnabledSetting,
            resourceSharingProtectedResourceTypesSetting,
            threadPool.getThreadContext()
        );

        sf = new SecurityFilter(
            settings,
            privilegesConfiguration,
            adminDns,
            dlsFlsValve,
            auditLog,
            threadPool,
            cs,
            compatConfig,
            xffResolver,
            resourceAccessEvaluator
        );

        final String principalExtractorClass = settings.get(SSLConfigConstants.SECURITY_SSL_TRANSPORT_PRINCIPAL_EXTRACTOR_CLASS, null);

        if (principalExtractorClass == null) {
            principalExtractor = new DefaultPrincipalExtractor();
        } else {
            principalExtractor = ReflectionHelper.instantiatePrincipalExtractor(principalExtractorClass);
        }

        restLayerEvaluator = new RestLayerPrivilegesEvaluator(privilegesConfiguration);

        securityRestHandler = new SecurityRestFilter(
            backendRegistry,
            restLayerEvaluator,
            auditLog,
            threadPool,
            principalExtractor,
            settings,
            configPath,
            compatConfig
        );
        dcf = new DynamicConfigFactory(
            cr,
            settings,
            configPath,
            localClient,
            threadPool,
            cih,
            passwordHasher,
            passwordVerificationThrottle,
            apiTokenRepository,
            oboKeystoreKeys,
            dynamicConfigSecrets
        );
        dcf.registerDCFListener(backendRegistry);
        dcf.registerDCFListener(compatConfig);
        dcf.registerDCFListener(xffResolver);
        dcf.registerDCFListener(securityRestHandler);
        dcf.registerDCFListener(tokenManager);
        if (!(auditLog instanceof NullAuditLog)) {
            // Don't register if advanced modules is disabled in which case auditlog is instance of NullAuditLog
            dcf.registerDCFListener(auditLog);
        }

        cr.setDynamicConfigFactory(dcf);

        RemoteClusterIdentityPolicy remoteClusterIdentityPolicy = new RemoteClusterIdentityPolicy(
            settings.getAsBoolean(ConfigConstants.SECURITY_CCS_IGNORE_SOURCE_SECURITY_ROLES, false)
        );
        clusterService.getClusterSettings()
            .addSettingsUpdateConsumer(SecuritySettings.CCS_IGNORE_SOURCE_SECURITY_ROLES_SETTING, newValue -> {
                log.info("CCS ignore source security roles dynamically set to {}", newValue);
                remoteClusterIdentityPolicy.setIgnoreSourceSecurityRoles(newValue);
            });

        si = new SecurityInterceptor(
            settings,
            threadPool,
            backendRegistry,
            auditLog,
            principalExtractor,
            interClusterRequestEvaluator,
            cs,
            Objects.requireNonNull(sslExceptionHandler),
            Objects.requireNonNull(cih),
            sslConfig,
            OpenSearchSecurityPlugin::isActionTraceEnabled,
            userFactory,
            remoteClusterIdentityPolicy
        );
        components.add(principalExtractor);

        // NOTE: We need to create DefaultInterClusterRequestEvaluator before creating ConfigurationRepository since the latter requires
        // security index to be accessible which means
        // communication with other nodes is already up. However for the communication to be up, there needs to be trusted nodes_dn. Hence
        // the base values from opensearch.yml
        // is used to first establish trust between same cluster nodes and there after dynamic config is loaded if enabled.
        // Check the runtime type rather than the configured class name, so a legacy class name that failed to load and fell back to the
        // default evaluator still receives dynamic nodes_dn updates.
        if (interClusterRequestEvaluator instanceof DefaultInterClusterRequestEvaluator defaultEvaluator) {
            defaultEvaluator.subscribeForChanges(dcf);
        }

        components.add(adminDns);
        components.add(cr);
        components.add(xffResolver);
        components.add(backendRegistry);
        components.add(auditLog);
        components.add(privilegesConfiguration);
        components.add(restLayerEvaluator);
        components.add(si);
        components.add(dcf);
        components.add(userService);
        components.add(passwordHasher);
        components.add(apiTokenRepository);
        components.add(rolePermissionValidator);
        components.add(registeredActions);

        components.add(sslSettingsManager);
        if (isSslCertReloadEnabled(settings) && sslCertificatesHotReloadEnabled(settings)) {
            throw new OpenSearchException(
                "Either "
                    + SECURITY_SSL_CERT_RELOAD_ENABLED
                    + " or "
                    + SECURITY_SSL_CERTIFICATES_HOT_RELOAD_ENABLED
                    + " can be set to true, but not both."
            );
        }

        if (sslCertificatesHotReloadEnabled(settings) && !isSslCertReloadEnabled(settings)) {
            sslSettingsManager.addSslConfigurationsChangeListener(resourceWatcherService);
        }

        final var allowDefaultInit = settings.getAsBoolean(SECURITY_ALLOW_DEFAULT_INIT_SECURITYINDEX, false);
        final var useClusterState = useClusterStateToInitSecurityConfig(settings);
        if (!sslConfig.isSslOnlyMode() && !isDisabled(settings) && allowDefaultInit && useClusterState) {
            clusterService.addListener(cr);
        }

        return components;
    }

    @Override
    public List<NamedWriteableRegistry.Entry> getNamedWriteables() {
        return List.of(
            new NamedWriteableRegistry.Entry(ClusterState.Custom.class, SecurityMetadata.TYPE, SecurityMetadata::new),
            new NamedWriteableRegistry.Entry(NamedDiff.class, SecurityMetadata.TYPE, SecurityMetadata::readDiffFrom),
            // Reader for ResourceSharing so ShareResponse's readNamedWriteable(ResourceSharing.class) round-trips.
            new NamedWriteableRegistry.Entry(ResourceSharing.class, ResourceSharing.NAME, ResourceSharing::new)
        );
    }

    @Override
    public Settings additionalSettings() {

        if (disabled) {
            return Settings.EMPTY;
        }

        final Settings.Builder builder = Settings.builder();

        builder.put(super.additionalSettings());

        builder.put(LegacyRolesClaimFormat.nodeAttributeSettings(settings));

        if (!sslConfig.isSslOnlyMode()) {
            builder.put(NetworkModule.TRANSPORT_TYPE_KEY, "org.opensearch.security.ssl.http.netty.SecuritySSLNettyTransport");
            builder.put(NetworkModule.HTTP_TYPE_KEY, "org.opensearch.security.http.SecurityHttpServerTransport");
            if (FipsMode.isEnabled() && !settings.hasValue(ConfigConstants.SECURITY_RESTAPI_PASSWORD_MIN_LENGTH)) {
                builder.put(ConfigConstants.SECURITY_RESTAPI_PASSWORD_MIN_LENGTH, PasswordValidator.FIPS_MIN_PASSWORD_LENGTH);
            }
        }
        return builder.build();
    }

    @Override
    public List<Setting<?>> getSettings() {
        List<Setting<?>> settings = new ArrayList<Setting<?>>();
        settings.addAll(super.getSettings());
        settings.add(DynamicConfigSecrets.SETTING);

        settings.add(Setting.boolSetting(ConfigConstants.SECURITY_SSL_ONLY, false, Property.NodeScope, Property.Filtered));

        // CCS: allow remote cluster to ignore source-propagated security roles
        settings.add(SecuritySettings.CCS_IGNORE_SOURCE_SECURITY_ROLES_SETTING);

        // currently dual mode is supported only when ssl_only is enabled, but this stance would change in future
        settings.add(SecuritySettings.SSL_DUAL_MODE_SETTING);
        settings.add(SecuritySettings.LEGACY_OPENDISTRO_SSL_DUAL_MODE_SETTING);

        // Dynamic audit toggle — works in all modes (FGAC, SSL-only, disabled)
        settings.add(SecuritySettings.AUDIT_ENABLED_SETTING);
        settings.add(SecuritySettings.AUDIT_ENABLE_STANDALONE);

        // Protected index settings
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_PROTECTED_INDICES_ENABLED_KEY,
                ConfigConstants.SECURITY_PROTECTED_INDICES_ENABLED_DEFAULT,
                Property.NodeScope,
                Property.Filtered,
                Property.Final
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_PROTECTED_INDICES_KEY,
                ConfigConstants.SECURITY_PROTECTED_INDICES_DEFAULT,
                Function.identity(),
                Property.NodeScope,
                Property.Filtered,
                Property.Final
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_PROTECTED_INDICES_ROLES_KEY,
                ConfigConstants.SECURITY_PROTECTED_INDICES_ROLES_DEFAULT,
                Function.identity(),
                Property.NodeScope,
                Property.Filtered,
                Property.Final
            )
        );

        // System index settings
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_SYSTEM_INDICES_ENABLED_KEY,
                ConfigConstants.SECURITY_SYSTEM_INDICES_ENABLED_DEFAULT,
                Property.NodeScope,
                Property.Filtered,
                Property.Final
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_SYSTEM_INDICES_KEY,
                ConfigConstants.SECURITY_SYSTEM_INDICES_DEFAULT,
                Function.identity(),
                Property.NodeScope,
                Property.Filtered,
                Property.Final,
                Property.Deprecated
            )
        );
        settings.add(SecuritySettings.SYSTEM_INDICES_RESTORE_INDICES_SETTING);
        settings.add(SecuritySettings.SYSTEM_INDICES_RESTORE_DYNAMIC_ENABLED_SETTING);

        settings.add(PasswordHasherFactory.ALGORITHM);

        settings.add(PasswordHasherFactory.BCRYPT_ROUNDS);

        settings.add(PasswordHasherFactory.BCRYPT_MINOR);

        settings.add(PasswordHasherFactory.PBKDF2_ITERATIONS);

        settings.add(PasswordHasherFactory.PBKDF2_LENGTH);

        settings.add(PasswordHasherFactory.PBKDF2_FUNCTION);

        settings.add(PasswordHasherFactory.ARGON2_ITERATIONS);
        settings.add(PasswordHasherFactory.ARGON2_MEMORY);
        settings.add(PasswordHasherFactory.ARGON2_PARALLELISM);
        settings.add(PasswordHasherFactory.ARGON2_LENGTH);
        settings.add(PasswordHasherFactory.ARGON2_TYPE);
        settings.add(PasswordHasherFactory.ARGON2_VERSION);

        // Security - Audit (registered outside sslOnlyMode gate for standalone audit logging)
        settings.add(Setting.simpleString(ConfigConstants.SECURITY_AUDIT_TYPE_DEFAULT, Property.NodeScope, Property.Filtered));
        settings.add(Setting.groupSetting(ConfigConstants.SECURITY_AUDIT_CONFIG_ROUTES + ".", Property.NodeScope));
        settings.add(Setting.groupSetting(ConfigConstants.SECURITY_AUDIT_CONFIG_ENDPOINTS + ".", Property.NodeScope));
        settings.add(Setting.intSetting(ConfigConstants.SECURITY_AUDIT_THREADPOOL_SIZE, 10, Property.NodeScope, Property.Filtered));
        settings.add(
            Setting.intSetting(ConfigConstants.SECURITY_AUDIT_THREADPOOL_MAX_QUEUE_LEN, 100 * 1000, Property.NodeScope, Property.Filtered)
        );
        settings.add(
            Setting.boolSetting(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_LOG_REQUEST_BODY, true, Property.NodeScope, Property.Filtered)
        );
        settings.add(
            Setting.boolSetting(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_INDICES, true, Property.NodeScope, Property.Filtered)
        );
        settings.add(
            Setting.boolSetting(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_REST, true, Property.NodeScope, Property.Filtered)
        );
        settings.add(
            Setting.boolSetting(ConfigConstants.OPENDISTRO_SECURITY_AUDIT_ENABLE_TRANSPORT, true, Property.NodeScope, Property.Filtered)
        );
        final List<String> disabledCategories = new ArrayList<String>(2);
        disabledCategories.add("AUTHENTICATED");
        disabledCategories.add("GRANTED_PRIVILEGES");
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_TRANSPORT_CATEGORIES,
                disabledCategories,
                Function.identity(),
                Property.NodeScope
            )
        ); // not filtered here
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_CONFIG_DISABLED_REST_CATEGORIES,
                disabledCategories,
                Function.identity(),
                Property.NodeScope
            )
        ); // not filtered here
        final List<String> ignoredUsers = new ArrayList<String>(2);
        ignoredUsers.add("kibanaserver");
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_USERS,
                ignoredUsers,
                Function.identity(),
                Property.NodeScope
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_IGNORE_REQUESTS,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope
            )
        ); // not filtered here
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_AUDIT_IGNORE_HEADERS,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_RESOLVE_BULK_REQUESTS,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.OPENDISTRO_SECURITY_AUDIT_EXCLUDE_SENSITIVE_HEADERS,
                true,
                Property.NodeScope,
                Property.Filtered
            )
        );

        Arrays.stream(FilterEntries.values()).map(filterEntry -> {
            switch (filterEntry) {
                case DISABLE_CATEGORIES:
                    return SecuritySettings.AUDIT_DISABLED_CATEGORIES;
                case DISABLE_REST_CATEGORIES:
                    return SecuritySettings.AUDIT_DISABLED_REST_CATEGORIES;
                case DISABLE_TRANSPORT_CATEGORIES:
                    return SecuritySettings.AUDIT_DISABLED_TRANSPORT_CATEGORIES;
                case IGNORE_REQUESTS:
                    return SecuritySettings.AUDIT_IGNORE_REQUESTS;
                case IGNORE_HEADERS:
                    return SecuritySettings.AUDIT_IGNORE_HEADERS;
                case IGNORE_USERS:
                    return SecuritySettings.AUDIT_IGNORE_USERS;
                case ENABLE_REST:
                    return SecuritySettings.AUDIT_ENABLE_REST;
                case ENABLE_TRANSPORT:
                    return SecuritySettings.AUDIT_ENABLE_TRANSPORT;
                case EXCLUDE_SENSITIVE_HEADERS:
                    return SecuritySettings.AUDIT_EXCLUDE_SENSITIVE_HEADERS;
                case LOG_REQUEST_BODY:
                    return SecuritySettings.AUDIT_LOG_REQUEST_BODY;
                case RESOLVE_INDICES:
                    return SecuritySettings.AUDIT_RESOLVE_INDICES;
                case RESOLVE_BULK_REQUESTS:
                    return SecuritySettings.AUDIT_RESOLVE_BULK_REQUESTS;
                default:
                    throw new RuntimeException("Please add support for new FilterEntries value '" + filterEntry.name() + "'");
            }
        }).forEach(settings::add);

        // Body logging exclusions (dynamic) and action groups (static)
        settings.add(SecuritySettings.AUDIT_BODY_LOGGING_EXCLUSIONS);
        settings.add(SecuritySettings.AUDIT_ACTION_GROUPS);

        // Security - Audit - Sink
        //
        // IMPORTANT: In SSL-only mode the settings filter no longer blanket-strips the entire
        // plugins.security.audit.config.* subtree — it only strips the credential-bearing group
        // settings (endpoints.* / routes.*). Every secret registered directly under config.*
        // (passwords, tokens, webhook URLs, PEM material, host lists, TLS ciphers/protocols, etc.)
        // MUST carry Property.Filtered individually. If you add a new sink credential under this
        // prefix, add Property.Filtered to its registration — otherwise it will be exposed to
        // unauthenticated settings readers in SSL-only mode.
        // See: allSensitiveConfigSettingsAreFiltered() test for automated enforcement.
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_INDEX,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_TYPE,
                Property.NodeScope,
                Property.Filtered
            )
        );
        // TODO: default to true in 4.0
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_INDEX_TEMPLATE_ENABLED,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );

        // Internal OpenSearch DataStream
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_DATASTREAM_NAME,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_DATASTREAM_TEMPLATE_MANAGE,
                true,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_DATASTREAM_TEMPLATE_NAME,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.intSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_DATASTREAM_TEMPLATE_NUMBER_OF_SHARDS,
                1,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.intSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_OPENSEARCH_DATASTREAM_TEMPLATE_NUMBER_OF_REPLICAS,
                0,
                Property.NodeScope,
                Property.Filtered
            )
        );

        // External OpenSearch
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_HTTP_ENDPOINTS,
                Lists.newArrayList("localhost:9200"),
                Function.identity(),
                Property.NodeScope,
                Property.Filtered
            )
        ); // Filtered: static external-sink infrastructure (host list), not panel-managed dynamic config
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_CONFIG_USERNAME,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_CONFIG_PASSWORD,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_ENABLE_SSL,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_VERIFY_HOSTNAMES,
                true,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_ENABLE_SSL_CLIENT_AUTH,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_PEMCERT_CONTENT,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_PEMCERT_FILEPATH,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_PEMKEY_CONTENT,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_PEMKEY_FILEPATH,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_PEMKEY_PASSWORD,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_PEMTRUSTEDCAS_CONTENT,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_PEMTRUSTEDCAS_FILEPATH,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_JKS_CERT_ALIAS,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_ENABLED_SSL_CIPHERS,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope,
                Property.Filtered
            )
        );// Filtered: static external-sink TLS config, not panel-managed dynamic config
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_EXTERNAL_OPENSEARCH_ENABLED_SSL_PROTOCOLS,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope,
                Property.Filtered
            )
        );// Filtered: static external-sink TLS config, not panel-managed dynamic config

        // Webhooks
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_WEBHOOK_URL,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_WEBHOOK_FORMAT,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_WEBHOOK_SSL_VERIFY,
                true,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_WEBHOOK_PEMTRUSTEDCAS_FILEPATH,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_WEBHOOK_PEMTRUSTEDCAS_CONTENT,
                Property.NodeScope,
                Property.Filtered
            )
        );

        // Log4j
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_LOG4J_LOGGER_NAME,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.simpleString(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX + ConfigConstants.SECURITY_AUDIT_LOG4J_LEVEL,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.intSetting(
                ConfigConstants.SECURITY_AUDIT_CONFIG_DEFAULT_PREFIX
                    + ConfigConstants.SECURITY_AUDIT_LOG4J_MAXIMUM_INDEX_CHARACTERS_PER_MESSAGE,
                Integer.MAX_VALUE,
                255,
                Property.NodeScope,
                Property.Filtered
            )
        );

        // Compliance (registered outside sslOnlyMode gate for standalone compliance tracking)
        // New prefix (plugins.security.audit.compliance.*) — dynamic
        settings.add(SecuritySettings.COMPLIANCE_ENABLED);
        settings.add(SecuritySettings.COMPLIANCE_WRITE_WATCHED_INDICES);
        settings.add(SecuritySettings.COMPLIANCE_WRITE_METADATA_ONLY);
        settings.add(SecuritySettings.COMPLIANCE_WRITE_LOG_DIFFS);
        settings.add(SecuritySettings.COMPLIANCE_EXTERNAL_CONFIG_ENABLED);
        settings.add(SecuritySettings.COMPLIANCE_INTERNAL_CONFIG_ENABLED);
        settings.add(SecuritySettings.COMPLIANCE_READ_METADATA_ONLY);
        settings.add(SecuritySettings.COMPLIANCE_READ_WATCHED_FIELDS);
        settings.add(SecuritySettings.COMPLIANCE_READ_IGNORE_USERS);
        settings.add(SecuritySettings.COMPLIANCE_WRITE_IGNORE_USERS);
        // Legacy prefix (opendistro_security.compliance.*) — kept for backwards compatibility
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_WRITE_WATCHED_INDICES,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_READ_WATCHED_FIELDS,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_WRITE_METADATA_ONLY,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_READ_METADATA_ONLY,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_WRITE_LOG_DIFFS,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_EXTERNAL_CONFIG_ENABLED,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_READ_IGNORE_USERS,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.OPENDISTRO_SECURITY_COMPLIANCE_HISTORY_WRITE_IGNORE_USERS,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope
            )
        );
        settings.add(
            Setting.boolSetting(
                ConfigConstants.SECURITY_COMPLIANCE_DISABLE_ANONYMOUS_AUTHENTICATION,
                false,
                Property.NodeScope,
                Property.Filtered
            )
        );
        settings.add(
            Setting.listSetting(
                ConfigConstants.SECURITY_COMPLIANCE_IMMUTABLE_INDICES,
                Collections.emptyList(),
                Function.identity(),
                Property.NodeScope
            )
        );
        // Registered in every mode, because SecurityRestApiActions registers an update consumer wherever it is built.
        settings.add(SecuritySettings.RESTAPI_MAX_STRING_LENGTH);

        if (!sslConfig.isSslOnlyMode()) {
            settings.add(
                Setting.listSetting(
                    ConfigConstants.SECURITY_AUTHCZ_ADMIN_DN,
                    Collections.emptyList(),
                    Function.identity(),
                    Property.NodeScope
                )
            ); // not filtered here

            settings.add(Setting.simpleString(ConfigConstants.SECURITY_CONFIG_INDEX_NAME, Property.NodeScope, Property.Filtered));
            settings.add(Setting.groupSetting(ConfigConstants.SECURITY_AUTHCZ_IMPERSONATION_DN + ".", Property.NodeScope)); // not filtered
                                                                                                                            // here

            settings.add(Setting.simpleString(ConfigConstants.SECURITY_CERT_OID, Property.NodeScope, Property.Filtered));

            settings.add(SecuritySettings.LEGACY_INTERCLUSTER_REQUEST_EVALUATOR_CLASS);
            settings.add(SecuritySettings.INTERCLUSTER_REQUEST_EVALUATOR);
            settings.add(
                Setting.listSetting(ConfigConstants.SECURITY_NODES_DN, Collections.emptyList(), Function.identity(), Property.NodeScope)
            );// not filtered here

            settings.add(Setting.boolSetting(ConfigConstants.SECURITY_NODES_DN_DYNAMIC_CONFIG_ENABLED, false, Property.NodeScope));// not
                                                                                                                                   // filtered
                                                                                                                                   // here

            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_ENABLE_SNAPSHOT_RESTORE_PRIVILEGE,
                    ConfigConstants.SECURITY_DEFAULT_ENABLE_SNAPSHOT_RESTORE_PRIVILEGE,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_CHECK_SNAPSHOT_RESTORE_WRITE_PRIVILEGES,
                    ConfigConstants.SECURITY_DEFAULT_CHECK_SNAPSHOT_RESTORE_WRITE_PRIVILEGES,
                    Property.NodeScope,
                    Property.Filtered
                )
            );

            settings.add(Setting.boolSetting(ConfigConstants.SECURITY_DISABLED, false, Property.NodeScope, Property.Filtered));

            settings.add(SecuritySettings.CACHE_TTL_SETTING);
            settings.add(SecuritySettings.PASSWORD_VERIFICATION_THROTTLING_ENABLED_SETTING);
            settings.add(SecuritySettings.MAX_CONCURRENT_PASSWORD_VERIFICATIONS_SETTING);
            settings.add(SecuritySettings.INCORRECT_CREDENTIAL_CACHE_TTL_SETTING);
            settings.add(SecuritySettings.INCORRECT_CREDENTIAL_CACHE_MAX_SIZE_SETTING);

            // Security
            settings.add(
                Setting.boolSetting(ConfigConstants.SECURITY_ADVANCED_MODULES_ENABLED, true, Property.NodeScope, Property.Filtered)
            );
            settings.add(
                Setting.boolSetting(ConfigConstants.SECURITY_ALLOW_UNSAFE_DEMOCERTIFICATES, false, Property.NodeScope, Property.Filtered)
            );
            settings.add(Setting.boolSetting(SECURITY_ALLOW_DEFAULT_INIT_SECURITYINDEX, false, Property.NodeScope, Property.Filtered));
            settings.add(Setting.boolSetting(SECURITY_ALLOW_DEFAULT_INIT_USE_CLUSTER_STATE, false, Property.NodeScope, Property.Filtered));
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_BACKGROUND_INIT_IF_SECURITYINDEX_NOT_EXIST,
                    true,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(SecuritySettings.DFM_EMPTY_OVERRIDES_ALL_SETTING);
            settings.add(Setting.groupSetting(ConfigConstants.SECURITY_AUTHCZ_REST_IMPERSONATION_USERS + ".", Property.NodeScope)); // not
                                                                                                                                    // filtered
                                                                                                                                    // here

            settings.add(Setting.simpleString(ConfigConstants.SECURITY_ROLES_MAPPING_RESOLUTION, Property.NodeScope, Property.Filtered));
            settings.add(SecuritySettings.DISABLE_ENVVAR_REPLACEMENT_SETTING);

            settings.add(
                Setting.simpleString(ConfigConstants.SECURITY_MASKED_FIELDS_ALGORITHM_DEFAULT, Property.NodeScope, Property.Filtered)
            );

            // Kerberos
            settings.add(Setting.simpleString(ConfigConstants.SECURITY_KERBEROS_KRB5_FILEPATH, Property.NodeScope, Property.Filtered));
            settings.add(
                Setting.simpleString(ConfigConstants.SECURITY_KERBEROS_ACCEPTOR_KEYTAB_FILEPATH, Property.NodeScope, Property.Filtered)
            );
            settings.add(Setting.simpleString(ConfigConstants.SECURITY_KERBEROS_ACCEPTOR_PRINCIPAL, Property.NodeScope, Property.Filtered));

            // OpenSearch Security - REST API
            settings.add(
                Setting.listSetting(
                    ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED,
                    Collections.emptyList(),
                    Function.identity(),
                    Property.NodeScope
                )
            ); // not filtered here
            settings.add(Setting.groupSetting(ConfigConstants.SECURITY_RESTAPI_ENDPOINTS_DISABLED + ".", Property.NodeScope));
            settings.add(Setting.boolSetting(ConfigConstants.SECURITY_RESTAPI_ADMIN_ENABLED, false, Property.NodeScope, Property.Filtered));

            settings.add(
                Setting.simpleString(ConfigConstants.SECURITY_RESTAPI_PASSWORD_VALIDATION_REGEX, Property.NodeScope, Property.Filtered)
            );
            settings.add(
                Setting.simpleString(
                    ConfigConstants.SECURITY_RESTAPI_PASSWORD_VALIDATION_ERROR_MESSAGE,
                    Property.NodeScope,
                    Property.Filtered
                )
            );

            settings.add(
                Setting.intSetting(ConfigConstants.SECURITY_RESTAPI_PASSWORD_MIN_LENGTH, -1, -1, Property.NodeScope, Property.Filtered)
            );
            settings.add(
                Setting.simpleString(
                    ConfigConstants.SECURITY_RESTAPI_PASSWORD_SCORE_BASED_VALIDATION_STRENGTH,
                    PasswordValidator.ScoreStrength.STRONG.name(),
                    PasswordValidator.ScoreStrength::fromConfiguration,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(SecuritySettings.RESTAPI_BULK_MAX_ENTRIES);

            // Compliance settings moved outside the gate — see below

            settings.add(Setting.simpleString(ConfigConstants.SECURITY_COMPLIANCE_SALT, Property.NodeScope, Property.Filtered));
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_COMPLIANCE_HISTORY_INTERNAL_CONFIG_ENABLED,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(transportPassiveAuthSetting.getDynamicSetting());

            settings.add(dashboardsUrlSetting.getDynamicSetting());

            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_FILTER_SECURITYINDEX_FROM_ALL_REQUESTS,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );

            // compat
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_UNSUPPORTED_DISABLE_INTERTRANSPORT_AUTH_INITIALLY,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_UNSUPPORTED_DISABLE_REST_AUTH_INITIALLY,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(
                Setting.intSetting(
                    ConfigConstants.SECURITY_UNSUPPORTED_DELAY_INITIALIZATION_SECONDS,
                    0,
                    Property.NodeScope,
                    Property.Filtered
                )
            );

            // system integration
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_UNSUPPORTED_RESTORE_SECURITYINDEX_ENABLED,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(
                Setting.boolSetting(ConfigConstants.SECURITY_UNSUPPORTED_INJECT_USER_ENABLED, false, Property.NodeScope, Property.Filtered)
            );
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_UNSUPPORTED_INJECT_ADMIN_USER_ENABLED,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(SecuritySettings.LEGACY_UNSUPPORTED_ALLOW_NOW_IN_DLS);
            settings.add(SecuritySettings.ALLOW_NOW_IN_DLS);
            settings.add(
                Setting.boolSetting(
                    SECURITY_UNSUPPORTED_RESTAPI_ALLOW_SECURITYCONFIG_MODIFICATION,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(
                Setting.boolSetting(ConfigConstants.SECURITY_UNSUPPORTED_LOAD_STATIC_RESOURCES, true, Property.NodeScope, Property.Filtered)
            );
            settings.add(Setting.boolSetting(SECURITY_SSL_CERT_RELOAD_ENABLED, false, Property.NodeScope, Property.Filtered));
            settings.add(Setting.boolSetting(SECURITY_SSL_CERTIFICATES_HOT_RELOAD_ENABLED, false, Property.NodeScope, Property.Filtered));
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_UNSUPPORTED_ACCEPT_INVALID_CONFIG,
                    false,
                    Property.NodeScope,
                    Property.Filtered
                )
            );
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.SECURITY_SYSTEM_INDICES_PERMISSIONS_ENABLED_KEY,
                    ConfigConstants.SECURITY_SYSTEM_INDICES_PERMISSIONS_DEFAULT,
                    Property.NodeScope,
                    Property.Filtered
                )
            );

            // Privileges evaluation
            settings.add(RoleBasedActionPrivileges.PRECOMPUTED_PRIVILEGES_MAX_HEAP_SIZE);
            settings.add(RoleBasedActionPrivileges.PRECOMPUTED_PRIVILEGES_ENABLED);

            // Resource Sharing
            settings.add(resourceSharingEnabledSetting.getDynamicSetting());

            // resource marked here will be protected, other resources will not be protected with resource sharing model
            // Defaults to no resources as protected
            settings.add(resourceSharingProtectedResourceTypesSetting.getDynamicSetting());

            // Pre-graduation names of the two settings above. Registered so that an existing configuration is
            // still understood and so the setting upgraders below can resolve the old keys.
            settings.add(ResourceSharingFeatureFlagSetting.LEGACY_RESOURCE_SHARING_ENABLED);
            settings.add(ResourceSharingProtectedResourcesSetting.LEGACY_PROTECTED_TYPES);

            settings.add(UserFactory.Caching.MAX_SIZE);
            settings.add(UserFactory.Caching.EXPIRE_AFTER_ACCESS);

            // Security Config Version Index
            settings.add(
                Setting.boolSetting(
                    ConfigConstants.EXPERIMENTAL_SECURITY_CONFIGURATIONS_VERSIONS_ENABLED,
                    ConfigConstants.EXPERIMENTAL_SECURITY_CONFIGURATIONS_VERSIONS_ENABLED_DEFAULT,
                    Property.NodeScope,
                    Property.Filtered
                )
            );

            settings.add(
                Setting.simpleString(
                    ConfigConstants.SECURITY_CONFIG_VERSIONS_INDEX_NAME,
                    ConfigConstants.OPENSEARCH_SECURITY_DEFAULT_CONFIG_VERSIONS_INDEX,
                    Property.NodeScope,
                    Property.Filtered
                )
            );

            settings.add(
                Setting.intSetting(
                    ConfigConstants.SECURITY_CONFIG_VERSION_RETENTION_COUNT,
                    ConfigConstants.SECURITY_CONFIG_VERSION_RETENTION_COUNT_DEFAULT,
                    Property.NodeScope,
                    Property.Final
                )
            );

            settings.add(SecuritySettings.USER_ATTRIBUTE_SERIALIZATION_ENABLED_SETTING);
            settings.add(SecuritySettings.DLS_WRITE_BLOCKED);
            settings.add(DlsFlsValveImpl.Mode.SETTING);

            settings.add(Setting.groupSetting(ConfigConstants.OPENSEARCH_SECURITY_DLS_REQUEST_HEADERS_CONFIG + ".", Property.NodeScope
            // do not make this Property.Dynamic - as a security measure,
            // this can only be changed with access to the config file.
            ));
        }

        settings.addAll(OnBehalfOfKeys.getSettings());

        return settings;
    }

    @Override
    public List<SettingUpgrader<?>> getSettingUpgraders() {
        return List.of(
            ResourceSharingFeatureFlagSetting.RESOURCE_SHARING_ENABLED_UPGRADER,
            ResourceSharingProtectedResourcesSetting.PROTECTED_TYPES_UPGRADER
        );
    }

    @Override
    public void reload(Settings settings) {
        DynamicConfigFactory factory = dcf;
        if (factory == null) {
            dynamicConfigSecrets.reload(settings);
        } else {
            factory.reloadSecrets(settings);
        }
    }

    @Override
    public List<String> getSettingsFilter() {
        List<String> settingsFilter = new ArrayList<>();

        if (disabled) {
            return settingsFilter;
        }
        settingsFilter.add("opendistro_security.*");
        settingsFilter.add("plugins.security.transport_user_cache.*");
        settingsFilter.add("plugins.security.nodes_dn.*");
        settingsFilter.add("plugins.security.restapi.*");
        settingsFilter.add("plugins.security.ssl.*");
        settingsFilter.add("plugins.security.config_version.*");
        settingsFilter.add("plugins.security.nodes_dn_dynamic_config_enabled.*");
        settingsFilter.add("plugins.security.privileges_evaluation.*");
        settingsFilter.add("plugins.security.authcz.*");
        settingsFilter.add("plugins.security.password.*");
        settingsFilter.add("plugins.security.unsupported.*");
        // In SSL-only (standalone audit) mode there is no security index, so the audit config is stored in
        // cluster settings and the dashboards audit panel must read it back via GET _cluster/settings. Narrow
        // the audit filter to expose the dynamic config (plugins.security.audit.config.* and .compliance.*)
        // while keeping the credential-bearing sink settings (endpoints/routes) hidden. Secrets registered with
        // Property.Filtered (sink username/password/webhook.url, pem*, salt) remain stripped by core regardless.
        // FGAC keeps the original broad filter (its real config lives in the security index, not cluster settings).
        if (sslConfig.isSslOnlyMode()) {
            settingsFilter.add("plugins.security.audit.endpoints.*");
            settingsFilter.add("plugins.security.audit.routes.*");
        } else {
            settingsFilter.add("plugins.security.audit.*");
        }
        settingsFilter.add("plugins.security.compliance.*");
        return settingsFilter;
    }

    @Override
    public void onNodeStarted(DiscoveryNode localNode) {
        this.localNode.set(localNode);
        if (!sslConfig.isSslOnlyMode() && !client && !disabled && !useClusterStateToInitSecurityConfig(settings)) {
            cr.initOnNodeStart();
            if (apiTokenRepository != null) {
                apiTokenRepository.reloadApiTokensOnNodeStart(
                    ActionListener.wrap(
                        unused -> log.debug("API tokens loaded on node start"),
                        e -> log.warn("Failed to load API tokens on node start", e)
                    )
                );
            }
        }

        final Set<ModuleInfo> securityModules = ReflectionHelper.getModulesLoaded();
        log.info("{} OpenSearch Security modules loaded so far: {}", securityModules.size(), securityModules);
    }

    // below is a hack because it seems not possible to access RepositoriesService from a non guice class
    // the way of how deguice is organized is really a mess - hope this can be fixed in later versions
    // TODO check if this could be removed

    @Override
    public Collection<Class<? extends LifecycleComponent>> getGuiceServiceClasses() {

        if (client || disabled || sslConfig.isSslOnlyMode()) {
            return Collections.emptyList();
        }

        final List<Class<? extends LifecycleComponent>> services = new ArrayList<>(1);
        services.add(GuiceHolder.class);
        return services;
    }

    @Override
    public Function<String, Predicate<String>> getFieldFilter() {
        return index -> {
            if (threadPool == null || dlsFlsValve == null) {
                return NOOP_FIELD_PREDICATE;
            }

            PrivilegesEvaluationContext ctx = this.dlsFlsBaseContext != null
                ? this.dlsFlsBaseContext.getPrivilegesEvaluationContext()
                : null;

            boolean indexHasRestrictions = false;
            try {
                indexHasRestrictions = dlsFlsValve.indexHasFlsRestrictions(index, ctx);

                if (!indexHasRestrictions) {
                    return NOOP_FIELD_PREDICATE;
                }
            } catch (PrivilegesEvaluationException e) {
                log.error("Error while evaluating FLS restrictions for {}", index, e);
            }

            return field -> {
                try {
                    return dlsFlsValve.isFieldAllowed(index, field, ctx);
                } catch (PrivilegesEvaluationException e) {
                    log.error("Error while evaluating FLS for {}.{}", index, field, e);
                    return false;
                }
            };
        };
    }

    @Override
    public Collection<SystemIndexDescriptor> getSystemIndexDescriptors(Settings settings) {
        List<SystemIndexDescriptor> systemIndexDescriptors = new ArrayList<>();

        final SecurityIndexIdentity securityIndex = new SecurityIndexIdentity(settings);
        final SystemIndexDescriptor apiTokenSystemIndexDescriptor = new SystemIndexDescriptor(
            ConfigConstants.OPENSEARCH_API_TOKENS_INDEX,
            "Security API token index"
        );
        final SystemIndexDescriptor securityIndexDescriptor = securityIndex.getDescriptor();
        systemIndexDescriptors.add(securityIndexDescriptor);
        systemIndexDescriptors.add(apiTokenSystemIndexDescriptor);

        for (String resourceIndex : resourcePluginInfo.getResourceIndices()) {
            final SystemIndexDescriptor resourceSharingIndexDescriptor = new SystemIndexDescriptor(
                getSharingIndex(resourceIndex),
                "Resource Sharing index for index: " + resourceIndex
            );
            systemIndexDescriptors.add(resourceSharingIndexDescriptor);
        }

        if (SecurityConfigVersionHandler.isVersionIndexEnabled(settings)) {
            final String securityVersionsIndexPattern = settings.get(
                ConfigConstants.SECURITY_CONFIG_VERSIONS_INDEX_NAME,
                ConfigConstants.OPENSEARCH_SECURITY_DEFAULT_CONFIG_VERSIONS_INDEX
            );
            systemIndexDescriptors.add(new SystemIndexDescriptor(securityVersionsIndexPattern, "Security config versions index"));
        }

        return ImmutableList.copyOf(systemIndexDescriptors);
    }

    @Override
    public Subject getCurrentSubject() {
        return (Subject) threadPool.getThreadContext().getPersistent(OPENDISTRO_SECURITY_AUTHENTICATED_USER);
    }

    @Override
    public SecurityTokenManager getTokenManager() {
        return tokenManager;
    }

    /**
     * Finds the plugin's own {@code plugin-additional-permissions.yml}.
     * {@code getResource} asks the parent loader first, and a plugin's parent includes the plugins it extends, so it
     * can return the file of an extended plugin. A plugin loader is a {@link URLClassLoader}, whose
     * {@code findResource} searches only the plugin's own jars.
     *
     * @param pluginClassLoader the class loader of the plugin
     * @return the file, or null if the plugin has none
     */
    static URL findPluginPermissionsFile(ClassLoader pluginClassLoader) {
        if (pluginClassLoader instanceof URLClassLoader urlClassLoader) {
            return urlClassLoader.findResource(PLUGIN_PERMISSIONS_FILE);
        }
        return pluginClassLoader.getResource(PLUGIN_PERMISSIONS_FILE);
    }

    @Override
    public PluginSubject getPluginSubject(Plugin plugin) {
        PluginSubject subject = new SecurePluginSubject(threadPool, settings, plugin);
        if (!client && !disabled && !sslConfig.isSslOnlyMode()) {
            String pluginPrincipal = subject.getPrincipal().getName();
            URL resource = findPluginPermissionsFile(plugin.getClass().getClassLoader());
            RoleV7 pluginPermissions;
            if (resource == null) {
                log.info(
                    "plugin-additional-permissions.yml not found on classpath for plugin {}, using empty permissions",
                    pluginPrincipal
                );
                pluginPermissions = new RoleV7();
                pluginPermissions.setCluster_permissions(new ArrayList<>());
            } else {
                try {
                    pluginPermissions = RoleV7.fromPluginPermissionsFile(resource);
                } catch (IOException e) {
                    throw new OpenSearchSecurityException(e.getMessage(), e);
                }
            }
            pluginPermissions.getCluster_permissions().add(BulkAction.NAME);
            privilegesConfiguration.updatePluginToActionPrivileges(pluginPrincipal, pluginPermissions);
        }
        return subject;
    }

    @Override
    public Optional<SecureSettingsFactory> getSecureSettingFactory(Settings settings) {
        return Optional.of(
            new OpenSearchSecureSettingsFactory(
                threadPool,
                sslSettingsManager,
                evaluateSslExceptionHandler(),
                securityRestHandler,
                sslConfig,
                migrateSettings(settings),
                this::isNodeCertificate
            )
        );
    }

    /**
     * Whether a peer certificate chain is a node of this cluster, by the rules transport uses for inter-node requests
     * (nodes_dn, the dynamic nodes DN list, the node OID). Empty in SSL-only mode, where no evaluator exists.
     */
    private Optional<Boolean> isNodeCertificate(final X509Certificate[] peerCerts) {
        final InterClusterRequestEvaluator evaluator = nodeCertificateEvaluator;
        if (evaluator == null) {
            return Optional.empty();
        }
        // The node's own transport certificates, as the transport passes its local certificates: the OID evaluator
        // compares them with the peer.
        final X509Certificate[] localCerts = sslSettingsManager.sslContextHandler(CertType.TRANSPORT)
            .map(
                handler -> handler.keyMaterialCertificates()
                    .map(org.opensearch.security.ssl.config.Certificate::x509Certificate)
                    .toArray(X509Certificate[]::new)
            )
            .orElse(null);
        return isNodeCertificate(evaluator, principalExtractor, localCerts, peerCerts);
    }

    static Optional<Boolean> isNodeCertificate(
        final InterClusterRequestEvaluator evaluator,
        final PrincipalExtractor principalExtractor,
        final X509Certificate[] localCerts,
        final X509Certificate[] peerCerts
    ) {
        if (evaluator == null || principalExtractor == null || peerCerts == null || peerCerts.length == 0) {
            return Optional.empty();
        }
        final String principal = principalExtractor.extractPrincipal(peerCerts[0], PrincipalExtractor.Type.TRANSPORT);
        // There is no transport request for this check; the built-in evaluators (nodes_dn, OID) do not read it.
        return Optional.of(evaluator.isInterClusterRequest(null, localCerts, peerCerts, principal));
    }

    @Override
    public void loadExtensions(ExtensionLoader loader) {
        // discover & register resource-sharing extensions and their types
        Set<ResourceSharingExtension> exts = new HashSet<>(loader.loadExtensions(ResourceSharingExtension.class));
        resourcePluginInfo.setResourceSharingExtensions(exts);

        // load action-groups in memory
        ResourceAccessLevelHelper.loadAccessLevelConfig(resourcePluginInfo);

        // ResourceSharingExtension extends SecurityConfigExtension, so all resource-sharing
        // plugins are also config extensions. Collect them along with any standalone
        // SecurityConfigExtension implementations (plugins that only bring roles, not resources).
        Set<SecurityConfigExtension> configExts = new HashSet<>(exts);
        try {
            configExts.addAll(loader.loadExtensions(SecurityConfigExtension.class));
        } catch (Exception e) {
            // No standalone SecurityConfigExtension implementations found — that's fine
        }

        // load plugin-provided default roles into the static roles pool
        SecurityDynamicConfiguration<RoleV7> pluginRoles = PluginDefaultRolesHelper.loadDefaultRoles(configExts);
        DynamicConfigFactory.setPluginDefaultRoles(pluginRoles);
    }

    public static class GuiceHolder implements LifecycleComponent {

        private static RepositoriesService repositoriesService;
        private static RemoteClusterService remoteClusterService;
        private static IndicesService indicesService;
        private static PitService pitService;
        private static BackendRegistry backendRegistry;
        private static AuditLogImpl auditLog;
        private static PrivilegesConfiguration privilegesConfiguration;
        private static volatile OpensearchDynamicSetting<String> dashboardsUrlSetting;

        private static ExtensionsManager extensionsManager;

        @Inject
        public GuiceHolder(
            final RepositoriesService repositoriesService,
            final TransportService transportService,
            IndicesService indicesService,
            PitService pitService,
            ExtensionsManager extensionsManager,
            BackendRegistry backendRegistry,
            AuditLogImpl auditLog
        ) {
            GuiceHolder.repositoriesService = repositoriesService;
            GuiceHolder.remoteClusterService = transportService.getRemoteClusterService();
            GuiceHolder.indicesService = indicesService;
            GuiceHolder.pitService = pitService;
            GuiceHolder.extensionsManager = extensionsManager;
            GuiceHolder.backendRegistry = backendRegistry;
            GuiceHolder.auditLog = auditLog;
        }

        public static RepositoriesService getRepositoriesService() {
            return repositoriesService;
        }

        public static RemoteClusterService getRemoteClusterService() {
            return remoteClusterService;
        }

        public static IndicesService getIndicesService() {
            return indicesService;
        }

        public static PitService getPitService() {
            return pitService;
        }

        public static ExtensionsManager getExtensionsManager() {
            return extensionsManager;
        }

        public static BackendRegistry getBackendRegistry() {
            return backendRegistry;
        }

        public static AuditLog getAuditLog() {
            return auditLog;
        }

        public static OpensearchDynamicSetting<String> getDashboardsUrlSetting() {
            return dashboardsUrlSetting;
        }

        public static void setDashboardsUrlSetting(OpensearchDynamicSetting<String> setting) {
            dashboardsUrlSetting = setting;
        }

        @Override
        public void close() {}

        @Override
        public Lifecycle.State lifecycleState() {
            return null;
        }

        @Override
        public void addLifecycleListener(LifecycleListener listener) {}

        @Override
        public void removeLifecycleListener(LifecycleListener listener) {}

        @Override
        public void start() {}

        @Override
        public void stop() {}

    }
}
