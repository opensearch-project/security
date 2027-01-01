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

package org.opensearch.security.auth.ldap2;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;
import java.util.UUID;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.auth.AuthenticationBackend;
import org.opensearch.security.auth.AuthenticationContext;
import org.opensearch.security.auth.Destroyable;
import org.opensearch.security.auth.ImpersonationBackend;
import org.opensearch.security.auth.ldap.backend.LDAPAuthenticationBackend;
import org.opensearch.security.auth.ldap.util.ConfigConstants;
import org.opensearch.security.auth.ldap.util.LdapHelper;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.security.user.User;
import org.opensearch.security.util.SettingsBasedSSLConfigurator.SSLConfigException;

import org.ldaptive.BindConnectionInitializer;
import org.ldaptive.ConnectionConfig;
import org.ldaptive.ConnectionFactory;
import org.ldaptive.Credential;
import org.ldaptive.DefaultConnectionFactory;
import org.ldaptive.LdapEntry;
import org.ldaptive.LdapException;
import org.ldaptive.PooledConnectionFactory;
import org.ldaptive.ReturnAttributes;

public class LDAPAuthenticationBackend2 implements AuthenticationBackend, ImpersonationBackend, Destroyable {

    protected static final Logger log = LogManager.getLogger(LDAPAuthenticationBackend2.class);

    private final Settings settings;

    private final ConnectionFactory connectionFactory;

    private final LDAPUserSearcher userSearcher;
    private final int customAttrMaxValueLen;
    private final WildcardMatcher allowlistedCustomLdapAttrMatcher;
    private final String[] returnAttributes;
    private final boolean shouldFollowReferrals;

    public LDAPAuthenticationBackend2(final Settings settings, final Path configPath) throws SSLConfigException {
        this.settings = settings;

        LDAPConnectionFactoryFactory ldapConnectionFactoryFactory = new LDAPConnectionFactoryFactory(settings, configPath);

        try {
            this.connectionFactory = ldapConnectionFactoryFactory.createConnectionFactory();

            this.userSearcher = new LDAPUserSearcher(settings);
            this.returnAttributes = settings.getAsList(ConfigConstants.LDAP_RETURN_ATTRIBUTES, Arrays.asList(ReturnAttributes.ALL.value()))
                .toArray(new String[0]);
            this.shouldFollowReferrals = settings.getAsBoolean(ConfigConstants.FOLLOW_REFERRALS, ConfigConstants.FOLLOW_REFERRALS_DEFAULT);
            customAttrMaxValueLen = settings.getAsInt(ConfigConstants.LDAP_CUSTOM_ATTR_MAXVAL_LEN, 36);
            allowlistedCustomLdapAttrMatcher = WildcardMatcher.from(
                settings.getAsList(ConfigConstants.LDAP_CUSTOM_ATTR_WHITELIST, Collections.singletonList("*"))
            );
        } catch (Exception e) {
            // The pool is already open, and this backend will never be destroyed otherwise
            try {
                destroy();
            } catch (Exception cleanupFailure) {
                // Keep the original failure as the cause
                e.addSuppressed(cleanupFailure);
            }
            throw e;
        }
    }

    @Override
    public User authenticate(AuthenticationContext context) throws OpenSearchSecurityException {
        return AccessController.doPrivilegedChecked(() -> authenticate0(context));
    }

    private User authenticate0(AuthenticationContext context) throws OpenSearchSecurityException {

        final String user = context.getCredentials().getUsername();
        byte[] password = context.getCredentials().getPassword();

        try {
            LdapEntry entry;
            try (LdapHelper ldap = new LdapHelper(connectionFactory)) {
                entry = userSearcher.exists(ldap, user, this.returnAttributes, this.shouldFollowReferrals);
            }

            // fake a user that no exists
            // makes guessing if a user exists or not harder when looking on the
            // authentication delay time
            if (entry == null && settings.getAsBoolean(ConfigConstants.LDAP_FAKE_LOGIN_ENABLED, false)) {
                String fakeLognDn = settings.get(
                    ConfigConstants.LDAP_FAKE_LOGIN_DN,
                    "CN=faketomakebindfail,DC=" + UUID.randomUUID().toString()
                );
                entry = LdapEntry.builder().dn(fakeLognDn).build();
                password = settings.get(ConfigConstants.LDAP_FAKE_LOGIN_PASSWORD, "fakeLoginPwd123").getBytes(StandardCharsets.UTF_8);
            } else if (entry == null) {
                throw new OpenSearchSecurityException("No user " + user + " found");
            }

            final String dn = entry.getDn();

            if (log.isTraceEnabled()) {
                log.trace("Try to authenticate dn {}", dn);
            }

            authenticateByLdapServer(dn, password);

            final String usernameAttribute = settings.get(ConfigConstants.LDAP_AUTHC_USERNAME_ATTRIBUTE, null);
            String username = dn;

            if (usernameAttribute != null && entry.getAttribute(usernameAttribute) != null) {
                username = entry.getAttribute(usernameAttribute).getStringValue();
            }

            if (log.isDebugEnabled()) {
                log.debug("Authenticated username {}", username);
            }

            // Make LdapEntry available to authz backends by adding it to the AuthencationContext
            context.addContextData(LdapEntry.class, entry);

            // by default all ldap attributes which are not binary and with a max value
            // length of 36 are included in the user object
            // if the whitelist contains at least one value then all attributes will be
            // additional check if whitelisted (whitelist can contain wildcard and regex)
            ImmutableMap<String, String> userAttributes = LDAPAuthenticationBackend.extractLdapAttributes(
                user,
                entry,
                customAttrMaxValueLen,
                allowlistedCustomLdapAttrMatcher
            );
            return new User(username, ImmutableSet.of(), ImmutableSet.of(), null, userAttributes, false);
        } catch (final Exception e) {
            if (log.isDebugEnabled()) {
                log.debug("Unable to authenticate user due to ", e);
            }
            throw new OpenSearchSecurityException(e.toString(), e);
        } finally {
            Arrays.fill(password, (byte) '\0');
        }

    }

    @Override
    public String getType() {
        return "ldap";
    }

    @Override
    public Optional<User> impersonate(User user) {
        return AccessController.doPrivileged(() -> {
            String userName = user.getName();

            try (LdapHelper ldap = new LdapHelper(connectionFactory)) {
                LdapEntry userEntry = this.userSearcher.exists(ldap, userName, this.returnAttributes, this.shouldFollowReferrals);

                if (userEntry != null) {
                    return Optional.of(
                        user.withAttributes(
                            LDAPAuthenticationBackend.extractLdapAttributes(
                                userName,
                                userEntry,
                                customAttrMaxValueLen,
                                allowlistedCustomLdapAttrMatcher
                            )
                        )
                    );
                } else {
                    return Optional.empty();
                }
            } catch (final Exception e) {
                log.warn("User {} does not exist due to exception", userName, e);
                return Optional.empty();
            }
        });
    }

    private void authenticateByLdapServer(final String dn, byte[] password) throws LdapException {
        // Create a new connection factory with the user's credentials for authentication
        ConnectionConfig originalConfig = connectionFactory.getConnectionConfig();
        ConnectionConfig authConfig = ConnectionConfig.builder()
            .url(originalConfig.getLdapUrl())
            .connectionStrategy(originalConfig.getConnectionStrategy())
            .connectTimeout(originalConfig.getConnectTimeout())
            .responseTimeout(originalConfig.getResponseTimeout())
            .sslConfig(originalConfig.getSslConfig())
            .useStartTLS(originalConfig.getUseStartTLS())
            .connectionInitializers(BindConnectionInitializer.builder().dn(dn).credential(new Credential(password)).build())
            .build();

        DefaultConnectionFactory userAuthFactory = new DefaultConnectionFactory(authConfig);

        AccessController.doPrivilegedChecked(() -> {
            try (var conn = userAuthFactory.getConnection()) {
                conn.open();
            } finally {
                userAuthFactory.close();
            }
            return null;
        });
    }

    @Override
    public synchronized void destroy() {
        if (this.connectionFactory instanceof PooledConnectionFactory pool && pool.isInitialized()) {
            pool.close();
        }
    }

}
