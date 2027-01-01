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

package org.opensearch.security.auth.ldap.backend;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;

import com.google.common.collect.HashMultimap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.common.Strings;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.auth.AuthenticationContext;
import org.opensearch.security.auth.AuthorizationBackend;
import org.opensearch.security.auth.ldap.util.ConfigConstants;
import org.opensearch.security.auth.ldap.util.LdapHelper;
import org.opensearch.security.auth.ldap.util.Utils;
import org.opensearch.security.auth.ldap2.LDAPConnectionFactoryFactory;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.security.user.User;

import org.ldaptive.BindConnectionInitializer;
import org.ldaptive.ConnectionConfig;
import org.ldaptive.ConnectionFactory;
import org.ldaptive.Credential;
import org.ldaptive.DefaultConnectionFactory;
import org.ldaptive.FilterTemplate;
import org.ldaptive.LdapAttribute;
import org.ldaptive.LdapEntry;
import org.ldaptive.LdapException;
import org.ldaptive.ResultCode;
import org.ldaptive.ReturnAttributes;
import org.ldaptive.SearchScope;
import org.ldaptive.sasl.Mechanism;
import org.ldaptive.sasl.SaslConfig;

public class LDAPAuthorizationBackend implements AuthorizationBackend {

    static final int ONE_PLACEHOLDER = 1;
    static final int TWO_PLACEHOLDER = 2;
    static final String DEFAULT_ROLEBASE = "";
    static final String DEFAULT_ROLESEARCH = "(member={0})";
    static final String DEFAULT_ROLENAME = "name";
    static final String DEFAULT_USERROLENAME = "memberOf";

    protected static final Logger log = LogManager.getLogger(LDAPAuthorizationBackend.class);
    private final Settings settings;
    private final WildcardMatcher skipUsersMatcher;
    private final WildcardMatcher excludeRolesMatcher;
    private final WildcardMatcher nestedRoleMatcher;
    private final Path configPath;
    private final List<Map.Entry<String, Settings>> roleBaseSettings;
    private final List<Map.Entry<String, Settings>> userBaseSettings;

    private final String[] returnAttributes;
    private final boolean shouldFollowReferrals;

    public LDAPAuthorizationBackend(final Settings settings, final Path configPath) {
        this.settings = settings;
        this.skipUsersMatcher = WildcardMatcher.from(settings.getAsList(ConfigConstants.LDAP_AUTHZ_SKIP_USERS));
        this.excludeRolesMatcher = WildcardMatcher.from(settings.getAsList(ConfigConstants.LDAP_AUTHZ_EXCLUDE_ROLES));
        this.nestedRoleMatcher = settings.getAsBoolean(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, false)
            ? WildcardMatcher.from(settings.getAsList(ConfigConstants.LDAP_AUTHZ_NESTEDROLEFILTER))
            : null;
        this.configPath = configPath;
        this.roleBaseSettings = getRoleSearchSettings(settings);
        this.userBaseSettings = LDAPAuthenticationBackend.getUserBaseSettings(settings);
        this.returnAttributes = settings.getAsList(ConfigConstants.LDAP_RETURN_ATTRIBUTES, Arrays.asList(ReturnAttributes.ALL.value()))
            .toArray(new String[0]);
        this.shouldFollowReferrals = settings.getAsBoolean(ConfigConstants.FOLLOW_REFERRALS, ConfigConstants.FOLLOW_REFERRALS_DEFAULT);
    }

    public static void checkConnection(final Settings settings, final Path configPath, String bindDn, byte[] password) throws Exception {
        AccessController.doPrivilegedChecked(() -> {
            if (log.isDebugEnabled()) {
                log.debug("bindDn {}, password {}", bindDn, password != null && password.length > 0 ? "****" : "<not set>");
            }

            if (bindDn != null && (password == null || password.length == 0)) {
                throw new LdapException("no bindDn or no Password");
            }

            ConnectionConfig config = createConnectionConfig(settings, configPath);
            ConnectionConfig.Builder builder = ConnectionConfig.builder()
                .url(config.getLdapUrl())
                .useStartTLS(config.getUseStartTLS())
                .connectTimeout(config.getConnectTimeout())
                .responseTimeout(config.getResponseTimeout())
                .sslConfig(config.getSslConfig())
                .connectionInitializers(BindConnectionInitializer.builder().dn(bindDn).credential(new Credential(password)).build());

            DefaultConnectionFactory connFactory = new DefaultConnectionFactory(builder.build());
            try (var conn = connFactory.getConnection()) {
                conn.open();
            } finally {
                connFactory.close();
            }
            return null;
        });
    }

    public static ConnectionFactory getConnectionFactory(final Settings settings, final Path configPath) throws Exception {
        return AccessController.doPrivilegedChecked(() -> {
            ConnectionConfig config = createConnectionConfig(settings, configPath);
            return new DefaultConnectionFactory(config);
        });
    }

    private static List<Map.Entry<String, Settings>> getRoleSearchSettings(Settings settings) {
        Map<String, Settings> groupedSettings = settings.getGroups(ConfigConstants.LDAP_AUTHZ_ROLES, true);

        if (!groupedSettings.isEmpty()) {
            return Utils.getOrderedBaseSettings(groupedSettings);
        } else {
            return convertOldStyleSettingsToNewStyle(settings);
        }
    }

    private static List<Map.Entry<String, Settings>> convertOldStyleSettingsToNewStyle(Settings settings) {
        Map<String, Settings> result = new HashMap<>(1);
        Settings.Builder settingsBuilder = Settings.builder();
        settingsBuilder.put(ConfigConstants.LDAP_AUTHCZ_BASE, settings.get(ConfigConstants.LDAP_AUTHZ_ROLEBASE, DEFAULT_ROLEBASE));
        settingsBuilder.put(ConfigConstants.LDAP_AUTHCZ_SEARCH, settings.get(ConfigConstants.LDAP_AUTHZ_ROLESEARCH, DEFAULT_ROLESEARCH));
        result.put("convertedOldStyleSettings", settingsBuilder.build());
        return Collections.singletonList(result.entrySet().iterator().next());
    }

    private static ConnectionConfig createConnectionConfig(final Settings settings, final Path configPath) throws Exception {
        final boolean enableSSL = settings.getAsBoolean(ConfigConstants.LDAPS_ENABLE_SSL, false);
        final List<String> ldapHosts = settings.getAsList(ConfigConstants.LDAP_HOSTS, Collections.singletonList("localhost"));

        StringBuilder urlBuilder = new StringBuilder();
        for (String ldapHost : ldapHosts) {
            if (urlBuilder.length() > 0) urlBuilder.append(" ");
            if (ldapHost.contains("://")) {
                urlBuilder.append(ldapHost);
            } else {
                String[] split = ldapHost.split(":");
                int port = split.length > 1 ? Integer.parseInt(split[1]) : (enableSSL ? 636 : 389);
                urlBuilder.append("ldap").append(enableSSL ? "s" : "").append("://").append(split[0]).append(":").append(port);
            }
        }

        ConnectionConfig.Builder builder = ConnectionConfig.builder().url(urlBuilder.toString());

        LDAPConnectionFactoryFactory.configureSSL(builder, settings, configPath);
        configureBindCredentials(builder, settings);

        long connectTimeout = settings.getAsLong(ConfigConstants.LDAP_CONNECT_TIMEOUT, 5000L);
        long responseTimeout = settings.getAsLong(ConfigConstants.LDAP_RESPONSE_TIMEOUT, 0L);
        builder.connectTimeout(Duration.ofMillis(connectTimeout < 0L ? 0L : connectTimeout));
        builder.responseTimeout(Duration.ofMillis(responseTimeout < 0L ? 0L : responseTimeout));

        return builder.build();
    }

    private static void configureBindCredentials(ConnectionConfig.Builder builder, Settings settings) {
        final String bindDn = settings.get(ConfigConstants.LDAP_BIND_DN, null);
        final String password = settings.get(ConfigConstants.LDAP_PASSWORD, null);
        final boolean enableClientAuth = settings.getAsBoolean(
            ConfigConstants.LDAPS_ENABLE_SSL_CLIENT_AUTH,
            ConfigConstants.LDAPS_ENABLE_SSL_CLIENT_AUTH_DEFAULT
        );

        if (bindDn != null && password != null && !password.isEmpty()) {
            builder.connectionInitializers(BindConnectionInitializer.builder().dn(bindDn).credential(new Credential(password)).build());
        } else if (enableClientAuth) {
            builder.connectionInitializers(
                BindConnectionInitializer.builder().saslConfig(SaslConfig.builder().mechanism(Mechanism.EXTERNAL).build()).build()
            );
        }
    }

    @Override
    public User addRoles(User user, AuthenticationContext context) throws OpenSearchSecurityException {
        if (user == null) {
            return user;
        }

        String authenticatedUser;
        String originalUserName = context.getCredentials().getUsername();
        LdapEntry entry = context.getContextData(LdapEntry.class).orElse(null);
        String dn;

        if (entry != null) {
            dn = entry.getDn();
            authenticatedUser = dn;
        } else {
            dn = null;
            authenticatedUser = user.getName();
        }

        final boolean rolesearchEnabled = settings.getAsBoolean(ConfigConstants.LDAP_AUTHZ_ROLESEARCH_ENABLED, true);

        if (skipUsersMatcher.test(originalUserName) || skipUsersMatcher.test(authenticatedUser)) {
            return user;
        }

        try (LdapHelper ldap = LdapHelper.owning(getConnectionFactory(settings, configPath))) {
            Set<String> additionalRoles = new HashSet<>();

            if (dn == null) {

                if (isValidDn(authenticatedUser)) {
                    entry = ldap.lookup(authenticatedUser, this.returnAttributes, this.shouldFollowReferrals);
                    if (entry == null) {
                        throw new OpenSearchSecurityException("No user '" + authenticatedUser + "' found");
                    }
                } else {
                    entry = LDAPAuthenticationBackend.exists(
                        user.getName(),
                        ldap,
                        settings,
                        userBaseSettings,
                        this.returnAttributes,
                        this.shouldFollowReferrals
                    );
                    if (entry == null || entry.getDn() == null) {
                        throw new OpenSearchSecurityException("No user " + authenticatedUser + " found");
                    }
                }
                dn = entry.getDn();
            }

            final Set<LdapName> ldapRoles = new HashSet<>(150);
            final Set<String> nonLdapRoles = new HashSet<>(150);
            final HashMultimap<LdapName, Map.Entry<String, Settings>> resultRoleSearchBaseKeys = HashMultimap.create();

            final String userRoleNames = settings.get(ConfigConstants.LDAP_AUTHZ_USERROLENAME, DEFAULT_USERROLENAME);

            for (String userRoleName : userRoleNames.split(",")) {
                final String roleName = userRoleName.trim();
                if (entry.getAttribute(roleName) != null) {
                    final Collection<String> userRoles = entry.getAttribute(roleName).getStringValues();
                    for (final String possibleRoleDN : userRoles) {
                        if (isValidDn(possibleRoleDN)) {
                            LdapName ldapName = new LdapName(possibleRoleDN);
                            ldapRoles.add(ldapName);
                            resultRoleSearchBaseKeys.putAll(ldapName, this.roleBaseSettings);
                        } else {
                            nonLdapRoles.add(possibleRoleDN);
                        }
                    }
                }
            }

            final String roleName = settings.get(ConfigConstants.LDAP_AUTHZ_ROLENAME, DEFAULT_ROLENAME);
            final String userRoleAttributeName = settings.get(ConfigConstants.LDAP_AUTHZ_USERROLEATTRIBUTE, null);

            String userRoleAttributeValue = null;
            final LdapAttribute userRoleAttribute = entry.getAttribute(userRoleAttributeName);
            if (userRoleAttribute != null) {
                userRoleAttributeValue = Utils.getSingleStringValue(userRoleAttribute);
            }

            if (rolesearchEnabled) {
                for (Map.Entry<String, Settings> roleSearchSettingsEntry : roleBaseSettings) {
                    Settings roleSearchSettings = roleSearchSettingsEntry.getValue();

                    FilterTemplate filter = FilterTemplate.builder()
                        .filter(roleSearchSettings.get(ConfigConstants.LDAP_AUTHCZ_SEARCH, DEFAULT_ROLESEARCH))
                        .parameters(
                            dn,
                            originalUserName,
                            userRoleAttributeValue == null ? String.valueOf(TWO_PLACEHOLDER) : userRoleAttributeValue
                        )
                        .build();

                    List<LdapEntry> rolesResult = ldap.search(
                        roleSearchSettings.get(ConfigConstants.LDAP_AUTHCZ_BASE, DEFAULT_ROLEBASE),
                        filter,
                        SearchScope.SUBTREE,
                        this.returnAttributes,
                        this.shouldFollowReferrals
                    );

                    if (rolesResult != null && !rolesResult.isEmpty()) {
                        for (final Iterator<LdapEntry> iterator = rolesResult.iterator(); iterator.hasNext();) {
                            LdapEntry searchResultEntry = iterator.next();
                            LdapName ldapName = new LdapName(searchResultEntry.getDn());
                            ldapRoles.add(ldapName);
                            resultRoleSearchBaseKeys.put(ldapName, roleSearchSettingsEntry);
                        }
                    }
                }
            }

            if (nestedRoleMatcher != null) {
                final Set<LdapName> nestedReturn = new HashSet<>(ldapRoles);
                final Map<NestedRoleKey, Integer> expandedDepths = new HashMap<>();

                for (final LdapName roleLdapName : ldapRoles) {
                    Set<Map.Entry<String, Settings>> nameRoleSearchBaseKeys = resultRoleSearchBaseKeys.get(roleLdapName);
                    if (nameRoleSearchBaseKeys == null) {
                        log.error("Could not find roleSearchBaseKeys for " + roleLdapName + "; existing: " + resultRoleSearchBaseKeys);
                        continue;
                    }

                    final Set<LdapName> nestedRoles = resolveNestedRoles(
                        roleLdapName,
                        ldap,
                        userRoleNames,
                        0,
                        rolesearchEnabled,
                        nameRoleSearchBaseKeys,
                        expandedDepths
                    );
                    nestedReturn.addAll(nestedRoles);
                }

                for (final LdapName roleLdapName : nestedReturn) {
                    final String role = getRoleFromEntry(ldap, roleLdapName, roleName);
                    if (role != null && !excludeRolesMatcher.test(role)) {
                        additionalRoles.add(role);
                    }
                }
            } else {
                for (final LdapName roleLdapName : ldapRoles) {
                    final String role = getRoleFromEntry(ldap, roleLdapName, roleName);
                    if (role != null && !excludeRolesMatcher.test(role)) {
                        additionalRoles.add(role);
                    }
                }
            }

            additionalRoles.addAll(nonLdapRoles);
            return user.withRoles(additionalRoles);

        } catch (final Exception e) {
            throw new OpenSearchSecurityException(e.toString(), e);
        }
    }

    protected Set<LdapName> resolveNestedRoles(
        final LdapName roleDn,
        final LdapHelper ldap,
        String userRoleName,
        int depth,
        final boolean rolesearchEnabled,
        Set<Map.Entry<String, Settings>> roleSearchBaseSettingsSet
    ) throws OpenSearchSecurityException, LdapException {
        return resolveNestedRoles(roleDn, ldap, userRoleName, depth, rolesearchEnabled, roleSearchBaseSettingsSet, new HashMap<>());
    }

    /**
     * Resolves the roles that {@code roleDn} is nested in. {@code expandedDepths} is shared by all calls for one user, so a
     * group reached through several paths or a cycle is looked up and searched once, unless it is reached again at a
     * smaller depth, where the depth limit allows more of its parents to be resolved.
     */
    private Set<LdapName> resolveNestedRoles(
        final LdapName roleDn,
        final LdapHelper ldap,
        String userRoleName,
        int depth,
        final boolean rolesearchEnabled,
        Set<Map.Entry<String, Settings>> roleSearchBaseSettingsSet,
        final Map<NestedRoleKey, Integer> expandedDepths
    ) throws OpenSearchSecurityException, LdapException {

        if (nestedRoleMatcher.test(roleDn.toString())) {
            return Collections.emptySet();
        }

        depth++;

        final NestedRoleKey key = new NestedRoleKey(roleDn, Set.copyOf(roleSearchBaseSettingsSet));
        final Integer expandedDepth = expandedDepths.get(key);
        if (expandedDepth != null && expandedDepth <= depth) {
            // The earlier expansion already added everything this one would find.
            return Collections.emptySet();
        }
        expandedDepths.put(key, depth);

        final Set<LdapName> result = new HashSet<>(20);
        final HashMultimap<LdapName, Map.Entry<String, Settings>> resultRoleSearchBaseKeys = HashMultimap.create();

        final LdapEntry e0;
        try {
            e0 = ldap.lookup(roleDn.toString(), this.returnAttributes, this.shouldFollowReferrals);
        } catch (LdapException e) {
            if (e.getResultCode() == ResultCode.INVALID_DN_SYNTAX) {
                log.warn("Skipping nested role with invalid DN {}", roleDn);
                return Collections.emptySet();
            }
            throw e;
        }

        if (e0 == null) {
            return Collections.emptySet();
        }

        if (e0.getAttribute(userRoleName) != null) {
            final Collection<String> userRoles = e0.getAttribute(userRoleName).getStringValues();
            for (final String possibleRoleDN : userRoles) {
                if (isValidDn(possibleRoleDN)) {
                    try {
                        LdapName ldapName = new LdapName(possibleRoleDN);
                        result.add(ldapName);
                        resultRoleSearchBaseKeys.putAll(ldapName, this.roleBaseSettings);
                    } catch (InvalidNameException e) {
                        // ignore
                    }
                }
            }
        }

        if (rolesearchEnabled) {
            for (Map.Entry<String, Settings> roleSearchBaseSettingsEntry : Utils.getOrderedBaseSettings(roleSearchBaseSettingsSet)) {
                Settings roleSearchSettings = roleSearchBaseSettingsEntry.getValue();

                FilterTemplate filter = FilterTemplate.builder()
                    .filter(roleSearchSettings.get(ConfigConstants.LDAP_AUTHCZ_SEARCH, DEFAULT_ROLESEARCH))
                    .parameters(roleDn.toString(), roleDn.toString())
                    .build();

                List<LdapEntry> foundEntries = ldap.search(
                    roleSearchSettings.get(ConfigConstants.LDAP_AUTHCZ_BASE, DEFAULT_ROLEBASE),
                    filter,
                    SearchScope.SUBTREE,
                    this.returnAttributes,
                    this.shouldFollowReferrals
                );

                log.trace(
                    "Results for LDAP group search for {} in base {}: {} entries",
                    roleDn,
                    roleSearchBaseSettingsEntry.getKey(),
                    foundEntries.size()
                );
                if (foundEntries != null) {
                    for (final LdapEntry entry : foundEntries) {
                        try {
                            final LdapName dn = new LdapName(entry.getDn());
                            result.add(dn);
                            resultRoleSearchBaseKeys.put(dn, roleSearchBaseSettingsEntry);
                        } catch (final InvalidNameException e) {
                            throw new LdapException(e);
                        }
                    }
                }
            }
        }

        int maxDepth = ConfigConstants.LDAP_AUTHZ_MAX_NESTED_DEPTH_DEFAULT;
        try {
            maxDepth = settings.getAsInt(ConfigConstants.LDAP_AUTHZ_MAX_NESTED_DEPTH, ConfigConstants.LDAP_AUTHZ_MAX_NESTED_DEPTH_DEFAULT);
        } catch (Exception e) {
            log.error(ConfigConstants.LDAP_AUTHZ_MAX_NESTED_DEPTH + " is not parseable: ", e);
        }

        if (depth < maxDepth) {
            for (final LdapName nm : new HashSet<>(result)) {
                Set<Map.Entry<String, Settings>> nameRoleSearchBaseKeys = resultRoleSearchBaseKeys.get(nm);
                if (nameRoleSearchBaseKeys == null) continue;

                final Set<LdapName> in = resolveNestedRoles(
                    nm,
                    ldap,
                    userRoleName,
                    depth,
                    rolesearchEnabled,
                    nameRoleSearchBaseKeys,
                    expandedDepths
                );
                result.addAll(in);
            }
        }

        return result;
    }

    /** A group DN together with the role search bases used to find the groups it is a member of. */
    private record NestedRoleKey(LdapName roleDn, Set<Map.Entry<String, Settings>> roleSearchBases) {
    }

    @Override
    public String getType() {
        return "ldap";
    }

    private boolean isValidDn(final String dn) {
        if (Strings.isNullOrEmpty(dn)) {
            return false;
        }
        try {
            new LdapName(dn);
        } catch (final Exception e) {
            return false;
        }
        return true;
    }

    private String getRoleFromEntry(final LdapHelper ldap, final LdapName ldapName, final String role) {
        if (ldapName == null || Strings.isNullOrEmpty(role)) {
            return null;
        }

        if ("dn".equalsIgnoreCase(role)) {
            return ldapName.toString();
        }

        try {
            final LdapEntry roleEntry = ldap.lookup(ldapName.toString(), this.returnAttributes, this.shouldFollowReferrals);
            if (roleEntry != null) {
                final LdapAttribute roleAttribute = roleEntry.getAttribute(role);
                if (roleAttribute != null) {
                    return Utils.getSingleStringValue(roleAttribute);
                }
            }
        } catch (LdapException e) {
            log.error("Unable to handle role {} because of ", ldapName, e);
        }
        return null;
    }

}
