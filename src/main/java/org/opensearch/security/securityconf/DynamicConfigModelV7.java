/*
 * Copyright 2015-2017 floragunn GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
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

package org.opensearch.security.securityconf;

import java.net.InetAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map.Entry;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;

import com.google.common.base.Strings;
import com.google.common.collect.ArrayListMultimap;
import com.google.common.collect.Multimap;
import com.google.common.collect.Multimaps;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.action.apitokens.ApiTokenRepository;
import org.opensearch.security.auth.AuthDomain;
import org.opensearch.security.auth.AuthFailureListener;
import org.opensearch.security.auth.AuthenticationBackend;
import org.opensearch.security.auth.AuthorizationBackend;
import org.opensearch.security.auth.Destroyable;
import org.opensearch.security.auth.HTTPAuthenticator;
import org.opensearch.security.auth.blocking.ClientBlockRegistry;
import org.opensearch.security.auth.internal.InternalAuthenticationBackend;
import org.opensearch.security.auth.internal.NoOpAuthenticationBackend;
import org.opensearch.security.authtoken.jwt.EncryptionDecryptionUtil;
import org.opensearch.security.authtoken.jwt.JwtVendor;
import org.opensearch.security.authtoken.jwt.OnBehalfOfKeys;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.http.ApiTokenAuthenticator;
import org.opensearch.security.http.OnBehalfOfAuthenticator;
import org.opensearch.security.securityconf.impl.DashboardSignInOption;
import org.opensearch.security.securityconf.impl.v7.ConfigV7;
import org.opensearch.security.securityconf.impl.v7.ConfigV7.Authc;
import org.opensearch.security.securityconf.impl.v7.ConfigV7.AuthcDomain;
import org.opensearch.security.securityconf.impl.v7.ConfigV7.Authz;
import org.opensearch.security.securityconf.impl.v7.ConfigV7.AuthzDomain;
import org.opensearch.security.support.ReflectionHelper;

public class DynamicConfigModelV7 extends DynamicConfigModel {

    private final ConfigV7 config;
    private final Settings opensearchSettings;
    private final Path configPath;
    private SortedSet<AuthDomain> restAuthDomains;
    private Set<AuthorizationBackend> restAuthorizers;
    private List<Destroyable> destroyableComponents;
    private final InternalAuthenticationBackend iab;

    private List<AuthFailureListener> ipAuthFailureListeners;
    private Multimap<String, AuthFailureListener> authBackendFailureListeners;
    private List<ClientBlockRegistry<InetAddress>> ipClientBlockRegistries;
    private Multimap<String, ClientBlockRegistry<String>> authBackendClientBlockRegistries;
    private final ClusterInfoHolder cih;
    private final ApiTokenRepository apiTokenRepository;
    private final OnBehalfOfKeys oboKeystoreKeys;

    public DynamicConfigModelV7(
        ConfigV7 config,
        Settings opensearchSettings,
        Path configPath,
        InternalAuthenticationBackend iab,
        ClusterInfoHolder cih,
        ApiTokenRepository apiTokenRepository,
        OnBehalfOfKeys oboKeystoreKeys
    ) {
        super();
        this.config = config;
        this.opensearchSettings = opensearchSettings;
        this.configPath = configPath;
        this.iab = iab;
        this.cih = cih;
        this.apiTokenRepository = apiTokenRepository;
        this.oboKeystoreKeys = oboKeystoreKeys;
        try {
            buildAAA();
        } catch (RuntimeException e) {
            // This model is never used, so nothing else can release the components it already built
            destroy();
            throw e;
        }
    }

    @Override
    public SortedSet<AuthDomain> getRestAuthDomains() {
        return Collections.unmodifiableSortedSet(restAuthDomains);
    }

    @Override
    public Set<AuthorizationBackend> getRestAuthorizers() {
        return Collections.unmodifiableSet(restAuthorizers);
    }

    @Override
    public boolean isAnonymousAuthenticationEnabled() {
        return config.dynamic.http.anonymous_auth_enabled;
    }

    @Override
    public boolean isXffEnabled() {
        return config.dynamic.http.xff.enabled;
    }

    @Override
    public String getInternalProxies() {
        return config.dynamic.http.xff.internalProxies;
    }

    @Override
    public String getRemoteIpHeader() {
        return config.dynamic.http.xff.remoteIpHeader;
    }

    @Override
    public boolean isRestAuthDisabled() {
        return config.dynamic.disable_rest_auth;
    }

    @Override
    public boolean isInterTransportAuthDisabled() {
        return config.dynamic.disable_intertransport_auth;
    }

    @Override
    public boolean isRespectRequestIndicesEnabled() {
        return config.dynamic.respect_request_indices_options;
    }

    @Override
    public String getDashboardsServerUsername() {
        return config.dynamic.kibana.server_username;
    }

    @Override
    public String getDashboardsOpenSearchRole() {
        return config.dynamic.kibana.opendistro_role;
    }

    @Override
    public String getDashboardsIndexname() {
        return config.dynamic.kibana.index;
    }

    @Override
    public boolean isDashboardsMultitenancyEnabled() {
        return config.dynamic.kibana.multitenancy_enabled;
    }

    @Override
    public boolean isDashboardsPrivateTenantEnabled() {
        return config.dynamic.kibana.private_tenant_enabled;
    }

    @Override
    public String getDashboardsDefaultTenant() {
        return config.dynamic.kibana.default_tenant;
    }

    @Override
    public boolean isDnfofEnabled() {
        return config.dynamic.do_not_fail_on_forbidden;
    }

    @Override
    public String getFilteredAliasMode() {
        return config.dynamic.filtered_alias_mode;
    }

    @Override
    public String getHostsResolverMode() {
        return config.dynamic.hosts_resolver_mode;
    }

    @Override
    public boolean isDnfofForEmptyResultsEnabled() {
        return config.dynamic.do_not_fail_on_forbidden_empty;
    }

    @Override
    public List<AuthFailureListener> getIpAuthFailureListeners() {
        return Collections.unmodifiableList(ipAuthFailureListeners);
    }

    @Override
    public Multimap<String, AuthFailureListener> getAuthBackendFailureListeners() {
        return Multimaps.unmodifiableMultimap(authBackendFailureListeners);
    }

    @Override
    public List<ClientBlockRegistry<InetAddress>> getIpClientBlockRegistries() {
        return Collections.unmodifiableList(ipClientBlockRegistries);
    }

    @Override
    public Multimap<String, ClientBlockRegistry<String>> getAuthBackendClientBlockRegistries() {
        return Multimaps.unmodifiableMultimap(authBackendClientBlockRegistries);
    }

    @Override
    public List<DashboardSignInOption> getSignInOptions() {
        return config.dynamic.kibana.sign_in_options;
    }

    @Override
    public Settings getDynamicOnBehalfOfSettings() {
        return Settings.builder()
            .put(Settings.builder().loadFromSource(config.dynamic.on_behalf_of.configAsJson(), XContentType.JSON).build())
            .build();
    }

    private void buildAAA() {

        final SortedSet<AuthDomain> restAuthDomains0 = new TreeSet<>();
        final Set<AuthorizationBackend> restAuthorizers0 = new HashSet<>();
        final List<Destroyable> destroyableComponents0 = new LinkedList<>();
        destroyableComponents = Collections.unmodifiableList(destroyableComponents0);
        final List<AuthFailureListener> ipAuthFailureListeners0 = new ArrayList<>();
        final Multimap<String, AuthFailureListener> authBackendFailureListeners0 = ArrayListMultimap.create();
        final List<ClientBlockRegistry<InetAddress>> ipClientBlockRegistries0 = new ArrayList<>();
        final Multimap<String, ClientBlockRegistry<String>> authBackendClientBlockRegistries0 = ArrayListMultimap.create();

        final Authz authzDyn = config.dynamic.authz;

        for (final Entry<String, AuthzDomain> ad : authzDyn.getDomains().entrySet()) {
            final boolean httpEnabled = ad.getValue().http_enabled;

            if (httpEnabled) {
                try {

                    final String authzBackendClazz = ad.getValue().authorization_backend.type;
                    final AuthorizationBackend authorizationBackend;

                    if (authzBackendClazz.equals(InternalAuthenticationBackend.class.getName()) // NOSONAR
                        || authzBackendClazz.equals("internal")
                        || authzBackendClazz.equals("intern")) {
                        authorizationBackend = iab;
                        ReflectionHelper.addLoadedModule(InternalAuthenticationBackend.class);
                    } else {
                        authorizationBackend = newInstance(
                            authzBackendClazz,
                            "z",
                            Settings.builder()
                                .put(opensearchSettings)
                                // .putProperties(ads.getAsStringMap(DotPath.of("authorization_backend.config")),
                                // DynamicConfiguration.checkKeyFunction()).build(), configPath);
                                .put(
                                    Settings.builder()
                                        .loadFromSource(ad.getValue().authorization_backend.configAsJson(), XContentType.JSON)
                                        .build()
                                )
                                .build(),
                            configPath
                        );
                    }

                    if (httpEnabled) {
                        restAuthorizers0.add(authorizationBackend);
                    }

                    addIfDestroyable(destroyableComponents0, authorizationBackend);
                } catch (final Exception e) {
                    log.error("Unable to initialize AuthorizationBackend {} due to {}", ad, e.toString(), e);
                }
            }
        }

        final Authc authcDyn = config.dynamic.authc;

        for (final Entry<String, AuthcDomain> ad : authcDyn.getDomains().entrySet()) {
            final boolean httpEnabled = ad.getValue().http_enabled;

            if (httpEnabled) {
                try {
                    AuthenticationBackend authenticationBackend;
                    final String authBackendClazz = ad.getValue().authentication_backend.type;
                    if (authBackendClazz.equals(InternalAuthenticationBackend.class.getName()) // NOSONAR
                        || authBackendClazz.equals("internal")
                        || authBackendClazz.equals("intern")) {
                        authenticationBackend = iab;
                        ReflectionHelper.addLoadedModule(InternalAuthenticationBackend.class);
                    } else {
                        authenticationBackend = newInstance(
                            authBackendClazz,
                            "c",
                            Settings.builder()
                                .put(opensearchSettings)
                                // .putProperties(ads.getAsStringMap(DotPath.of("authentication_backend.config")),
                                // DynamicConfiguration.checkKeyFunction()).build()
                                .put(
                                    Settings.builder()
                                        .loadFromSource(ad.getValue().authentication_backend.configAsJson(), XContentType.JSON)
                                        .build()
                                )
                                .build(),
                            configPath
                        );
                    }
                    // Tracked before the HTTP authenticator is built, so the backend is released even if that fails
                    addIfDestroyable(destroyableComponents0, authenticationBackend);

                    String httpAuthenticatorType = ad.getValue().http_authenticator.type; // no default
                    HTTPAuthenticator httpAuthenticator = httpAuthenticatorType == null
                        ? null
                        : (HTTPAuthenticator) newInstance(
                            httpAuthenticatorType,
                            "h",
                            Settings.builder()
                                .put(opensearchSettings)
                                // .putProperties(ads.getAsStringMap(DotPath.of("http_authenticator.config")),
                                // DynamicConfiguration.checkKeyFunction()).build(),
                                .put(
                                    Settings.builder()
                                        .loadFromSource(ad.getValue().http_authenticator.configAsJson(), XContentType.JSON)
                                        .build()
                                )
                                .build()

                            ,
                            configPath
                        );

                    final AuthDomain _ad = new AuthDomain(
                        authenticationBackend,
                        httpAuthenticator,
                        ad.getValue().http_authenticator.challenge,
                        ad.getValue().order
                    );

                    if (httpEnabled && _ad.getHttpAuthenticator() != null) {
                        restAuthDomains0.add(_ad);
                    }

                    addIfDestroyable(destroyableComponents0, httpAuthenticator);

                } catch (final Exception e) {
                    log.error("Unable to initialize auth domain {} due to {}", ad, e.toString(), e);
                }

            }
        }

        /*
         * If the Api token authentication is configured:
         * Add the ApiToken authbackend in to the auth domains
         * Challenge: false - no need to iterate through the auth domains again when ApiToken authentication failed
         * order: -2 - prioritize the Api token authentication when it gets enabled
         */
        if (Boolean.TRUE.equals(config.dynamic.api_tokens.getEnabled())) {
            final AuthDomain _ad = new AuthDomain(
                new NoOpAuthenticationBackend(Settings.EMPTY, null),
                new ApiTokenAuthenticator(
                    Settings.builder().loadFromSource(config.dynamic.api_tokens.configAsJson(), XContentType.JSON).build(),
                    this.cih.getClusterName(),
                    apiTokenRepository
                ),
                false,
                -2
            );
            restAuthDomains0.add(_ad);
        }

        /*
         * If the OnBehalfOf (OBO) authentication is configured:
         * Add the OBO authbackend in to the auth domains
         * Challenge: false - no need to iterate through the auth domains again when OBO authentication failed
         * order: -1 - prioritize the OBO authentication when it gets enabled
         */
        Settings oboSettings = getDynamicOnBehalfOfSettings();
        final boolean inlineSigningKey = oboSettings.get(JwtVendor.SIGNING_KEY_PROPERTY_KEY) != null;
        final boolean inlineEncryptionKey = oboSettings.get(EncryptionDecryptionUtil.ENCRYPTION_KEY_PROPERTY_KEY) != null;
        final boolean keystoreSigningKey = oboKeystoreKeys.signingKey() != null;
        final boolean keystoreEncryptionKey = oboKeystoreKeys.encryptionKey() != null;
        // Both sources set: the node key wins, so the inline one would otherwise be ignored silently.
        if (inlineSigningKey && keystoreSigningKey) {
            warnInlineKeyIgnored(JwtVendor.SIGNING_KEY_PROPERTY_KEY);
        }
        if (inlineEncryptionKey && keystoreEncryptionKey) {
            warnInlineKeyIgnored(EncryptionDecryptionUtil.ENCRYPTION_KEY_PROPERTY_KEY);
        }
        // Either source is enough to verify OBO tokens.
        if (inlineSigningKey || keystoreSigningKey) {
            final AuthDomain _ad = new AuthDomain(
                new NoOpAuthenticationBackend(Settings.EMPTY, null),
                new OnBehalfOfAuthenticator(
                    getDynamicOnBehalfOfSettings(),
                    this.cih.getClusterName(),
                    oboKeystoreKeys,
                    this.cih.preUpgradeNodeTracker()::legacyFormatReadable
                ),
                false,
                -1
            );
            restAuthDomains0.add(_ad);
        }

        restAuthDomains = Collections.unmodifiableSortedSet(restAuthDomains0);
        restAuthorizers = Collections.unmodifiableSet(restAuthorizers0);

        createAuthFailureListeners(
            ipAuthFailureListeners0,
            authBackendFailureListeners0,
            ipClientBlockRegistries0,
            authBackendClientBlockRegistries0,
            destroyableComponents0
        );

        ipAuthFailureListeners = Collections.unmodifiableList(ipAuthFailureListeners0);
        ipClientBlockRegistries = Collections.unmodifiableList(ipClientBlockRegistries0);
        authBackendClientBlockRegistries = Multimaps.unmodifiableMultimap(authBackendClientBlockRegistries0);
        authBackendFailureListeners = Multimaps.unmodifiableMultimap(authBackendFailureListeners0);

    }

    /**
     * Releases the resources (for example SAML metadata resolvers and LDAP connection pools) held by the
     * authenticators, backends and auth failure listeners of this model. Call it once this model is no longer used.
     */
    @Override
    public void destroy() {
        for (Destroyable destroyable : destroyableComponents) {
            try {
                destroyable.destroy();
            } catch (Exception e) {
                log.error("Error while destroying " + destroyable, e);
            }
        }
    }

    private static void addIfDestroyable(final List<Destroyable> destroyableComponents, final Object component) {
        if (component instanceof Destroyable destroyable) {
            destroyableComponents.add(destroyable);
        }
    }

    private void warnInlineKeyIgnored(final String setting) {
        log.warn(
            "on_behalf_of.{} in the security configuration is ignored, "
                + "the key configured on the node (plugins.security.on_behalf_of.{}.*) is used",
            setting,
            setting
        );
    }

    private <T> T newInstance(final String clazzOrShortcut, String type, final Settings settings, final Path configPath) {
        final String clazz = authImplMap.computeIfAbsent(clazzOrShortcut + "_" + type, k -> clazzOrShortcut);
        return AccessController.doPrivileged(() -> ReflectionHelper.instantiateAAA(clazz, settings, configPath));
    }

    private String translateShortcutToClassName(final String clazzOrShortcut, final String type) {

        if (authImplMap.containsKey(clazzOrShortcut + "_" + type)) {
            return authImplMap.get(clazzOrShortcut + "_" + type);
        } else {
            return clazzOrShortcut;
        }
    }

    private void createAuthFailureListeners(
        List<AuthFailureListener> ipAuthFailureListeners,
        Multimap<String, AuthFailureListener> authBackendFailureListeners,
        List<ClientBlockRegistry<InetAddress>> ipClientBlockRegistries,
        Multimap<String, ClientBlockRegistry<String>> authBackendUserClientBlockRegistries,
        List<Destroyable> destroyableComponents0
    ) {

        for (Entry<String, ConfigV7.AuthFailureListener> entry : config.dynamic.auth_failure_listeners.getListeners().entrySet()) {

            Settings entrySettings = Settings.builder()
                .put(opensearchSettings)
                .put(Settings.builder().loadFromSource(entry.getValue().asJson(), XContentType.JSON).build())
                .build();

            String type = entry.getValue().type;
            String authenticationBackend = entry.getValue().authentication_backend;

            AuthFailureListener authFailureListener = newInstance(type, "authFailureListener", entrySettings, configPath);

            if (Strings.isNullOrEmpty(authenticationBackend)) {
                ipAuthFailureListeners.add(authFailureListener);

                if (authFailureListener instanceof ClientBlockRegistry) {
                    if (InetAddress.class.isAssignableFrom(((ClientBlockRegistry<?>) authFailureListener).getClientIdType())) {
                        @SuppressWarnings("unchecked")
                        ClientBlockRegistry<InetAddress> clientBlockRegistry = (ClientBlockRegistry<InetAddress>) authFailureListener;

                        ipClientBlockRegistries.add(clientBlockRegistry);
                    } else {
                        log.error(
                            "Illegal ClientIdType for AuthFailureListener"
                                + entry.getKey()
                                + ": "
                                + ((ClientBlockRegistry<?>) authFailureListener).getClientIdType()
                                + "; must be InetAddress."
                        );
                    }
                }

            } else {

                authenticationBackend = translateShortcutToClassName(authenticationBackend, "c");

                authBackendFailureListeners.put(authenticationBackend, authFailureListener);

                if (authFailureListener instanceof ClientBlockRegistry) {
                    if (String.class.isAssignableFrom(((ClientBlockRegistry<?>) authFailureListener).getClientIdType())) {
                        @SuppressWarnings("unchecked")
                        ClientBlockRegistry<String> clientBlockRegistry = (ClientBlockRegistry<String>) authFailureListener;

                        authBackendUserClientBlockRegistries.put(authenticationBackend, clientBlockRegistry);
                    } else {
                        log.error(
                            "Illegal ClientIdType for AuthFailureListener"
                                + entry.getKey()
                                + ": "
                                + ((ClientBlockRegistry<?>) authFailureListener).getClientIdType()
                                + "; must be InetAddress."
                        );
                    }
                }
            }

            addIfDestroyable(destroyableComponents0, authFailureListener);
        }

    }
}
