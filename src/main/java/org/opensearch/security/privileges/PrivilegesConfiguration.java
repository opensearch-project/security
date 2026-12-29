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
package org.opensearch.security.privileges;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.common.settings.Settings;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.indices.SystemIndexRegistry;
import org.opensearch.security.action.apitokens.ApiTokenRepository;
import org.opensearch.security.configuration.ConfigurationRepository;
import org.opensearch.security.identity.SecurePluginSubject;
import org.opensearch.security.privileges.actionlevel.RuntimeOptimizedActionPrivileges;
import org.opensearch.security.privileges.actionlevel.SubjectBasedActionPrivileges;
import org.opensearch.security.privileges.dlsfls.DlsFlsProcessedConfig;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.securityconf.DynamicConfigFactory;
import org.opensearch.security.securityconf.FlattenedActionGroups;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.ActionGroupsV7;
import org.opensearch.security.securityconf.impl.v7.ConfigV7;
import org.opensearch.security.securityconf.impl.v7.RoleV7;
import org.opensearch.security.securityconf.impl.v7.TenantV7;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.support.WildcardMatcher;

/**
 * This class manages and gives access to various additional classes which are derived from privileges related configuration in
 * the security plugin.
 * <p>
 *     This is especially:
 * <ul>
 *     <li>The current PrivilegesEvaluator instance</li>
 *     <li>The current Dashboards multi tenancy configuration</li>
 *     <li>The current action groups configuration</li>
 * </ul>
 * This class also manages updates to the different configuration objects.
 * <p>
 * Historically, most of this information has been located directly in PrivilegesEvaluator instances. To concentrate
 * the purpose of PrivilegesEvaluator to just action based privilege evaluation, the information was distributed amongst
 * several classes.
 */
public class PrivilegesConfiguration {
    private final static Logger log = LogManager.getLogger(PrivilegesConfiguration.class);

    private final AtomicReference<TenantPrivileges> tenantPrivileges = new AtomicReference<>(TenantPrivileges.EMPTY);
    private final AtomicReference<PrivilegesEvaluator> privilegesEvaluator;
    private final AtomicReference<RawConfiguration> rawConfiguration = new AtomicReference<>();
    private final Map<String, SubjectBasedActionPrivileges.PrivilegeSpecification> pluginIdToRolePrivileges = new HashMap<>();
    private final AtomicReference<DashboardsMultiTenancyConfiguration> multiTenancyConfiguration = new AtomicReference<>(
        DashboardsMultiTenancyConfiguration.DEFAULT
    );
    private final SpecialIndices specialIndices;
    private final AtomicReference<DlsFlsProcessedConfig> dlsFlsProcessedConfig = new AtomicReference<>();

    private ApiTokenRepository apiTokenRepository;
    private final Map<String, ActionPrivileges> tokenIdToActionPrivileges = new ConcurrentHashMap<>();

    private final FieldMasking.Config fieldMaskingConfig;

    public PrivilegesConfiguration(ConfigurationRepository configurationRepository, PrivilegesEvaluator.CoreDependencies coreDependencies) {

        this.privilegesEvaluator = new AtomicReference<>(
            new PrivilegesEvaluator.NotInitialized(coreDependencies.unavailablityReasonSupplier())
        );
        this.specialIndices = new SpecialIndices(coreDependencies.settings());
        this.fieldMaskingConfig = FieldMasking.Config.fromSettings(coreDependencies.settings());

        ApiTokenRepository apiTokenRepository = coreDependencies.apiTokenRepository();
        this.apiTokenRepository = apiTokenRepository;

        if (apiTokenRepository != null) {
            Settings settings = coreDependencies.settings();
            RuntimeOptimizedActionPrivileges.SpecialIndexProtection tokenIndexProtection =
                new RuntimeOptimizedActionPrivileges.SpecialIndexProtection(
                    specialIndices::isSystemIndex,
                    specialIndices::isSystemIndex,
                    indicesNeedingSpecialRoles(settings)
                );

            apiTokenRepository.subscribeOnChange(() -> {
                SecurityDynamicConfiguration<ActionGroupsV7> actionGroupsConfiguration = configurationRepository.getConfiguration(
                    CType.ACTIONGROUPS
                );
                FlattenedActionGroups flattenedActionGroups = new FlattenedActionGroups(actionGroupsConfiguration.withStaticConfig());
                Map<String, ActionPrivileges> newTokenPrivileges = new java.util.HashMap<>();
                apiTokenRepository.forEachToken(
                    (tokenId, role) -> newTokenPrivileges.put(
                        tokenId,
                        new SubjectBasedActionPrivileges(role, flattenedActionGroups, tokenIndexProtection, false)
                    )
                );
                // Atomic swap: add/update new entries, then remove stale ones
                tokenIdToActionPrivileges.putAll(newTokenPrivileges);
                tokenIdToActionPrivileges.keySet().retainAll(newTokenPrivileges.keySet());
            });
        }

        if (configurationRepository != null) {
            configurationRepository.subscribeOnChange(configMap -> {
                SecurityDynamicConfiguration<ActionGroupsV7> actionGroupsConfiguration = configurationRepository.getConfiguration(
                    CType.ACTIONGROUPS
                );
                SecurityDynamicConfiguration<RoleV7> rolesConfiguration = configurationRepository.getConfiguration(CType.ROLES)
                    .withStaticConfig();
                SecurityDynamicConfiguration<TenantV7> tenantConfiguration = configurationRepository.getConfiguration(CType.TENANTS)
                    .withStaticConfig();
                ConfigV7 generalConfiguration = configurationRepository.getConfiguration(CType.CONFIG).getCEntry(CType.CONFIG.name());

                RawConfiguration rawConfiguration = new RawConfiguration(
                    actionGroupsConfiguration,
                    rolesConfiguration,
                    tenantConfiguration,
                    PrivilegesEvaluator.GlobalDynamicSettings.fromConfigV7(generalConfiguration)
                );

                RawConfiguration oldRawConfiguration = this.rawConfiguration.getAndSet(rawConfiguration);

                PrivilegesEvaluator currentPrivilegesEvaluator = privilegesEvaluator.get();

                // We are targeting an initialized PrivilegesEvaluator; this might seem a bit redundant, but gives us
                // in the future the flexibility to introduce different implementations of PrivilegesEvaluator
                PrivilegesEvaluator.PrivilegeEvaluationMode targetMode = PrivilegesEvaluator.PrivilegeEvaluationMode.getFrom(
                    configurationRepository.getConfiguration(CType.CONFIG)
                );
                PrivilegesEvaluator.PrivilegeEvaluationMode currentMode = currentPrivilegesEvaluator.mode();

                boolean privilegesChanged = oldRawConfiguration == null
                    || !oldRawConfiguration.equals(rawConfiguration)
                    || currentMode != targetMode;
                if (privilegesChanged) {
                    log.debug("Privileges for PrivilegesEvaluator or DLS/FLS changed; updating.");

                    FlattenedActionGroups flattenedActionGroups = new FlattenedActionGroups(actionGroupsConfiguration.withStaticConfig());

                    boolean memberIndexPrivilegesYieldAliasPrivileges = currentMode != PrivilegesEvaluator.PrivilegeEvaluationMode.V4;

                    CompiledRoles newCompiledRoles = new CompiledRoles(
                        rolesConfiguration.withStaticConfig(),
                        flattenedActionGroups,
                        coreDependencies.namedXContentRegistry(),
                        fieldMaskingConfig,
                        memberIndexPrivilegesYieldAliasPrivileges
                    );

                    if (currentMode != targetMode) {
                        PrivilegesEvaluator.DynamicDependencies dynamicDependencies = new PrivilegesEvaluator.DynamicDependencies(
                            flattenedActionGroups,
                            buildStaticActionGroups(),
                            newCompiledRoles,
                            rawConfiguration.privilegesEvaluatorGlobalSettings,
                            specialIndices,
                            this.tenantPrivileges::get,
                            this.multiTenancyConfiguration::get,
                            this.pluginIdToRolePrivileges,
                            this.tokenIdToActionPrivileges
                        );
                        PrivilegesEvaluator oldInstance = privilegesEvaluator.getAndSet(
                            targetMode.factory.create(coreDependencies, dynamicDependencies)
                        );
                        if (oldInstance != null) {
                            oldInstance.shutdown();
                        }
                    } else {
                        privilegesEvaluator.get()
                            .updateConfiguration(
                                flattenedActionGroups,
                                newCompiledRoles,
                                rawConfiguration.privilegesEvaluatorGlobalSettings
                            );
                    }

                    try {
                        this.dlsFlsProcessedConfig.set(
                            new DlsFlsProcessedConfig(
                                newCompiledRoles,
                                coreDependencies.clusterStateSupplier().get().metadata().getIndicesLookup(),
                                coreDependencies.namedXContentRegistry(),
                                coreDependencies.settings(),
                                fieldMaskingConfig
                            )
                        );
                    } catch (Exception e) {
                        log.error("Error while updating DlsFlsProcessedConfig", e);
                    }

                    // Seed dfm_empty_overrides_all from the current cluster setting so a value
                    // set via the Cluster Settings API survives security configuration reloads.
                    // Without this, every reload rebuilds DlsFlsProcessedConfig from node settings
                    // and silently reverts the effective value (see #6815).
                    if (coreDependencies.clusterService() != null) {
                        boolean dfmEmptyOverridesAll = coreDependencies.clusterService()
                            .getClusterSettings()
                            .get(SecuritySettings.DFM_EMPTY_OVERRIDES_ALL_SETTING);
                        DlsFlsProcessedConfig config = this.dlsFlsProcessedConfig.get();
                        if (config != null) {
                            config.getDocumentPrivileges().setDfmEmptyOverridesAll(dfmEmptyOverridesAll);
                            config.getFieldPrivileges().setDfmEmptyOverridesAll(dfmEmptyOverridesAll);
                            config.getFieldMasking().setDfmEmptyOverridesAll(dfmEmptyOverridesAll);
                        }
                    }

                    try {
                        this.tenantPrivileges.set(
                            new TenantPrivileges(
                                rolesConfiguration,
                                tenantConfiguration,
                                flattenedActionGroups,
                                targetMode == PrivilegesEvaluator.PrivilegeEvaluationMode.LEGACY
                            )
                        );
                    } catch (Exception e) {
                        log.error("Error while updating TenantPrivileges", e);
                    }
                } else {
                    log.debug("Privileges for PrivilegesEvaluator and DLS/FLS did not change.");
                }

                if (apiTokenRepository != null && configMap.containsKey(CType.ACTIONGROUPS)) {
                    // Tokens may load before configuration at startup; also refresh custom action group permissions on reload.
                    apiTokenRepository.notifyAboutChanges();
                }

                try {
                    this.multiTenancyConfiguration.set(new DashboardsMultiTenancyConfiguration(generalConfiguration));
                } catch (Exception e) {
                    log.error("Error while updating DashboardsMultiTenancyConfiguration", e);
                }

            });
        }

        // For unit testing purposes, clusterService can be null
        if (coreDependencies.clusterService() != null) {
            coreDependencies.clusterService().addListener(event -> {
                this.privilegesEvaluator.get().updateClusterStateMetadata(coreDependencies.clusterStateSupplier());
            });
        }
    }

    /**
     * For testing only: Creates a passive PrivilegesConfiguration object with the given PrivilegesEvaluator implementation and otherwise
     * just defaults.
     */
    public PrivilegesConfiguration(PrivilegesEvaluator privilegesEvaluator) {
        this.privilegesEvaluator = new AtomicReference<>(privilegesEvaluator);
        this.specialIndices = new SpecialIndices(Settings.EMPTY);
        this.fieldMaskingConfig = FieldMasking.Config.DEFAULT;
    }

    /**
     * Returns the current tenant privileges object. Important: Do not store the references to the instances returned here; these will change
     * after configuration updates.
     */
    public TenantPrivileges tenantPrivileges() {
        return this.tenantPrivileges.get();
    }

    /**
     * Returns the current PrivilegesEvaluator implementation. Important: Do not store the references to the instances returned here; these will change
     * after configuration updates.
     */
    public PrivilegesEvaluator privilegesEvaluator() {
        return this.privilegesEvaluator.get();
    }

    /**
     * Returns the current Dashboards multi tenancy configuration. Important: Do not store the references to the instances returned here; these will change
     * after configuration updates.
     */
    public DashboardsMultiTenancyConfiguration multiTenancyConfiguration() {
        return this.multiTenancyConfiguration.get();
    }

    public DlsFlsProcessedConfig dlsFlsProcessedConfig() {
        return this.dlsFlsProcessedConfig.get();
    }

    public void updatePluginToActionPrivileges(String pluginIdentifier, RoleV7 pluginPermissions) {
        String pluginClassName = SecurePluginSubject.getPluginClassNameFromPrincipal(pluginIdentifier);
        if (pluginClassName == null) {
            log.error("Cannot update action privileges for plugin identifier '{}', invalid format", pluginIdentifier);
            return;
        }
        pluginIdToRolePrivileges.put(
            pluginIdentifier,
            new SubjectBasedActionPrivileges.PrivilegeSpecification(
                pluginPermissions,
                index -> SystemIndexRegistry.getPluginSystemIndexPredicate(pluginClassName).test(index)
            )
        );
    }

    /**
     * Flattens static_action_groups.yml for plugin privileges, which must not depend on dynamic action groups.
     * Call it when an evaluator is built: DynamicConfigFactory loads the static groups after this class is constructed.
     */
    private static FlattenedActionGroups buildStaticActionGroups() {
        return new FlattenedActionGroups(DynamicConfigFactory.addStatics(SecurityDynamicConfiguration.empty(CType.ACTIONGROUPS)));
    }

    private static RuntimeOptimizedActionPrivileges.SpecialIndexProtection.IndicesNeedingSpecialRoles indicesNeedingSpecialRoles(
        Settings settings
    ) {
        if (!settings.getAsBoolean(
            ConfigConstants.SECURITY_PROTECTED_INDICES_ENABLED_KEY,
            ConfigConstants.SECURITY_PROTECTED_INDICES_ENABLED_DEFAULT
        )) {
            return RuntimeOptimizedActionPrivileges.SpecialIndexProtection.IndicesNeedingSpecialRoles.DISABLED;
        }
        WildcardMatcher indexMatcher = WildcardMatcher.from(
            settings.getAsList(ConfigConstants.SECURITY_PROTECTED_INDICES_KEY, ConfigConstants.SECURITY_PROTECTED_INDICES_DEFAULT)
        );
        WildcardMatcher allowedRolesMatcher = WildcardMatcher.from(
            settings.getAsList(
                ConfigConstants.SECURITY_PROTECTED_INDICES_ROLES_KEY,
                ConfigConstants.SECURITY_PROTECTED_INDICES_ROLES_DEFAULT
            )
        );
        return new RuntimeOptimizedActionPrivileges.SpecialIndexProtection.IndicesNeedingSpecialRoles(
            true,
            indexMatcher,
            allowedRolesMatcher
        );
    }

    private static class RawConfiguration {
        final SecurityDynamicConfiguration<ActionGroupsV7> actionGroupsConfiguration;
        final SecurityDynamicConfiguration<RoleV7> rolesConfiguration;
        final SecurityDynamicConfiguration<TenantV7> tenantConfiguration;
        final PrivilegesEvaluator.GlobalDynamicSettings privilegesEvaluatorGlobalSettings;

        RawConfiguration(
            SecurityDynamicConfiguration<ActionGroupsV7> actionGroupsConfiguration,
            SecurityDynamicConfiguration<RoleV7> rolesConfiguration,
            SecurityDynamicConfiguration<TenantV7> tenantConfiguration,
            PrivilegesEvaluator.GlobalDynamicSettings privilegesEvaluatorGlobalSettings
        ) {
            this.actionGroupsConfiguration = actionGroupsConfiguration;
            this.rolesConfiguration = rolesConfiguration;
            this.tenantConfiguration = tenantConfiguration;
            this.privilegesEvaluatorGlobalSettings = privilegesEvaluatorGlobalSettings;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof RawConfiguration that)) {
                return false;
            }
            return Objects.equals(actionGroupsConfiguration, that.actionGroupsConfiguration)
                && Objects.equals(rolesConfiguration, that.rolesConfiguration)
                && Objects.equals(tenantConfiguration, that.tenantConfiguration)
                && Objects.equals(privilegesEvaluatorGlobalSettings, that.privilegesEvaluatorGlobalSettings);
        }

        @Override
        public int hashCode() {
            return Objects.hash(actionGroupsConfiguration, rolesConfiguration, tenantConfiguration, privilegesEvaluatorGlobalSettings);
        }
    }

}
