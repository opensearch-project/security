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
import java.nio.file.Paths;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.apache.commons.lang3.exception.ExceptionUtils;
import org.hamcrest.MatcherAssert;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.AuthenticationContext;
import org.opensearch.security.auth.ldap.NestedRoleSearchRecorder;
import org.opensearch.security.auth.ldap.backend.LDAPAuthenticationBackend;
import org.opensearch.security.auth.ldap.backend.LDAPAuthorizationBackend;
import org.opensearch.security.auth.ldap.srv.EmbeddedLDAPServer;
import org.opensearch.security.auth.ldap.util.ConfigConstants;
import org.opensearch.security.auth.ldap.util.LdapHelper;
import org.opensearch.security.ssl.util.SSLConfigConstants;
import org.opensearch.security.test.helper.file.FileHelper;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;

import org.ldaptive.Connection;
import org.ldaptive.LdapAttribute;
import org.ldaptive.LdapEntry;
import org.ldaptive.PooledConnectionFactory;
import org.ldaptive.ReturnAttributes;
import org.ldaptive.pool.BlockingTimeoutException;
import org.ldaptive.pool.IdlePruneStrategy;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;

@RunWith(Parameterized.class)
public class LdapBackendTestNewStyleConfig2 {

    static {
        System.setProperty("security.display_lic_none", "true");
    }

    private static EmbeddedLDAPServer ldapServer = null;

    private static int ldapPort;
    private static int ldapsPort;

    @BeforeClass
    public static void startLdapServer() throws Exception {
        ldapServer = new EmbeddedLDAPServer();
        ldapServer.start();
        ldapServer.applyLdif("base.ldif", "base2.ldif");
        ldapPort = ldapServer.getLdapPort();
        ldapsPort = ldapServer.getLdapsPort();
    }

    @org.junit.Rule
    public final LdapBackendCleanup backends = new LdapBackendCleanup();

    @Parameters
    public static Object[] parameters() {
        return new Object[] { Boolean.FALSE, Boolean.TRUE };
    }

    protected Settings.Builder createBaseSettings() {
        if (poolEnabled) {
            return Settings.builder().put(ConfigConstants.LDAP_POOL_ENABLED, true);
        } else {
            return Settings.builder();
        }
    }

    @Parameter
    public boolean poolEnabled;

    @Test
    public void testLdapAuthentication() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test(expected = OpenSearchSecurityException.class)
    public void testLdapAuthenticationFakeLogin() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAP_FAKE_LOGIN_ENABLED, true)
            .build();

        backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("unknown", "unknown"));
    }

    @Test(expected = OpenSearchSecurityException.class)
    public void testLdapInjection() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        String injectString = "*jack*";

        @SuppressWarnings("unused")
        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx(injectString, "secret"));
    }

    @Test
    public void testLdapAuthenticationBindDn() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put(ConfigConstants.LDAP_BIND_DN, "cn=Captain Spock,ou=people,o=TEST")
            .put(ConfigConstants.LDAP_PASSWORD, "spocksecret")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testLdapAuthenticationWrongBindDn() throws Exception {

        try {
            final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
                .put("users.u1.search", "(uid={0})")
                .put("users.u1.base", "ou=people,o=TEST")
                .put(ConfigConstants.LDAP_BIND_DN, "cn=Captain Spock,ou=people,o=TEST")
                .put(ConfigConstants.LDAP_PASSWORD, "wrong")
                .build();

            backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
            Assert.fail("Expected exception");
        } catch (Exception e) {
            Assert.assertTrue(ExceptionUtils.getStackTrace(e), ExceptionUtils.getStackTrace(e).contains("password was incorrect"));
        }
    }

    @Test(expected = OpenSearchSecurityException.class)
    public void testLdapAuthenticationBindFail() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "wrong"));
    }

    @Test(expected = OpenSearchSecurityException.class)
    public void testLdapAuthenticationNoUser() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("UNKNOWN", "UNKNOWN"));
    }

    @Test(expected = OpenSearchSecurityException.class)
    public void testLdapAuthenticationFail() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "xxxxx"));
    }

    @Test
    public void testLdapAuthenticationSSL() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapsPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ldap/truststore").path())
            .put("path.home", ".")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testLdapsFailoverToSecondHost() throws Exception {

        // .invalid never resolves (RFC 6761), so ldaptive fails over to localhost; the server certificate is checked
        // against the SNI name, so that must be the host actually reached, not the first configured one
        final Settings settings = createBaseSettings().putList(
            ConfigConstants.LDAP_HOSTS,
            "ldap.invalid:" + ldapsPort,
            "localhost:" + ldapsPort
        )
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ldap/truststore").path())
            .put("path.home", ".")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testLdapAuthenticationSSLPEMFile() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapsPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put(
                ConfigConstants.LDAPS_PEMTRUSTEDCAS_FILEPATH,
                FileHelper.getAbsoluteFilePathFromClassPath("ldap/root-ca.pem").toFile().getName()
            )
            .put("path.home", ".")
            .put("path.conf", FileHelper.getAbsoluteFilePathFromClassPath("ldap/root-ca.pem").getParent())
            .build();
        User user = backends.track(new LDAPAuthenticationBackend2(settings, Paths.get("src/test/resources/ldap")))
            .authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testLdapAuthenticationSSLPEMText() throws Exception {

        final Settings settingsFromFile = Settings.builder()
            .loadFromPath(Paths.get(FileHelper.getAbsoluteFilePathFromClassPath("ldap/test1.yml").toFile().getAbsolutePath()))
            .build();
        Settings settings = Settings.builder().put(settingsFromFile).putList("hosts", "localhost:" + ldapsPort).build();
        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testLdapAuthenticationSSLSSLv3() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapsPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ldap/truststore").path())
            .putList("enabled_ssl_protocols", "SSLv3")
            .put("path.home", ".")
            .build();

        Exception error = Assert.assertThrows(
            Exception.class,
            () -> backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"))
        );
        assertThat(
            org.apache.commons.lang3.exception.ExceptionUtils.getRootCause(error).getMessage(),
            is("SSLv3 is not supported for LDAP")
        );
    }

    @Test
    public void testLdapAuthenticationSSLUnknownCipher() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapsPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ldap/truststore").path())
            .putList("enabled_ssl_ciphers", "AAA")
            .put("path.home", ".")
            .build();

        Exception error = Assert.assertThrows(
            Exception.class,
            () -> backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"))
        );
        assertThat(
            org.apache.commons.lang3.exception.ExceptionUtils.getRootCause(error).getMessage(),
            is("No supported LDAP cipher suites in [AAA]")
        );
    }

    @Test
    public void testLdapAuthenticationSpecialCipherProtocol() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapsPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ldap/truststore").path())
            .putList("enabled_ssl_protocols", "TLSv1.2")
            .putList("enabled_ssl_ciphers", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA")
            .put("path.home", ".")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));

    }

    @Test
    public void testLdapAuthenticationSSLNoKeystore() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapsPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ldap/truststore").path())
            .put("path.home", ".")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testLdapAuthenticationSSLFailPlain() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_SSL, true)
            .build();

        try {
            backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
            Assert.fail("Expected exception");
        } catch (final Exception e) {
            assertThat(e.getCause().getClass(), is(IllegalStateException.class));
        }
    }

    @Test
    public void testLdapExists() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        final LDAPAuthenticationBackend2 lbe = backends.track(new LDAPAuthenticationBackend2(settings, null));
        Assert.assertTrue(lbe.impersonate(new User("jacksonm")).isPresent());
        Assert.assertFalse(lbe.impersonate(new User("doesnotexist")).isPresent());
    }

    @Test
    public void testPoolLimitsAndValidation() throws Exception {
        org.junit.Assume.assumeTrue(poolEnabled);
        for (String type : List.of("blocking", "soft")) {
            Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
                .put(ConfigConstants.LDAP_POOL_MIN_SIZE, 1)
                .put(ConfigConstants.LDAP_POOL_MAX_SIZE, 1)
                .put(ConfigConstants.LDAP_POOL_TYPE, type)
                .put(ConfigConstants.LDAP_POOL_PRUNING_PERIOD, 7)
                .put(ConfigConstants.LDAP_POOL_IDLE_TIME, 12)
                .put("validation.enabled", true)
                .put("validation.on_checkout", true)
                .put("validation.on_checkin", true)
                .put("validation.period", 9)
                .put("validation.timeout", 4)
                .build();
            PooledConnectionFactory pool = (PooledConnectionFactory) new LDAPConnectionFactoryFactory(settings, null)
                .createConnectionFactory();
            try {
                Assert.assertTrue(pool.isValidateOnCheckIn());
                Assert.assertTrue(pool.isValidateOnCheckOut());
                Assert.assertTrue(pool.isValidatePeriodically());
                assertThat(pool.getValidator().getValidatePeriod(), is(Duration.ofMinutes(9)));
                assertThat(pool.getValidator().getValidateTimeout(), is(Duration.ofSeconds(4)));
                assertThat(pool.getPruneStrategy().getPrunePeriod(), is(Duration.ofMinutes(7)));
                assertThat(((IdlePruneStrategy) pool.getPruneStrategy()).getIdleTime(), is(Duration.ofMinutes(12)));
                try (Connection first = pool.getConnection()) {
                    first.open();
                    pool.setBlockWaitTime(Duration.ofMillis(25));
                    if ("blocking".equals(type)) {
                        Assert.assertThrows(BlockingTimeoutException.class, pool::getConnection);
                    } else {
                        try (Connection overflow = pool.getConnection()) {
                            overflow.open();
                            Assert.assertTrue(overflow.isOpen());
                            assertThat(pool.activeCount(), is(1));
                        }
                    }
                }
            } finally {
                pool.close();
            }
        }
    }

    @Test
    public void testLoginWithDestroyedBackends() throws Exception {
        // What a login that still runs on a previous configuration gets once that configuration is destroyed (#6814)
        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.search", "(uniqueMember={0})")
            .build();
        final LDAPAuthenticationBackend2 authenticationBackend = backends.track(new LDAPAuthenticationBackend2(settings, null));
        final LDAPAuthorizationBackend2 authorizationBackend = backends.track(new LDAPAuthorizationBackend2(settings, null));
        final User user = authenticationBackend.authenticate(ctx("jacksonm", "secret"));
        assertThat(authorizationBackend.addRoles(user, ctx("jacksonm", "secret")).getRoles().size(), is(2));

        authenticationBackend.destroy();
        authorizationBackend.destroy();

        if (poolEnabled) {
            // The connection pool is closed, so the login fails and BackendRegistry answers 401
            Assert.assertThrows(OpenSearchSecurityException.class, () -> authenticationBackend.authenticate(ctx("jacksonm", "secret")));
            Assert.assertThrows(OpenSearchSecurityException.class, () -> authorizationBackend.addRoles(user, ctx("jacksonm", "secret")));
        } else {
            // Without pooling every login opens its own connection, so there is nothing to release
            Assert.assertNotNull(authenticationBackend.authenticate(ctx("jacksonm", "secret")));
            assertThat(authorizationBackend.addRoles(user, ctx("jacksonm", "secret")).getRoles().size(), is(2));
        }
    }

    @Test
    public void testInvalidSettingsDoNotLeaveAConnectionPoolBehind() throws Exception {
        // A backend whose constructor fails is never returned, so nothing could destroy a pool it already opened (#6814)
        final Settings.Builder base = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST");
        final List<Settings> invalidSettings = List.of(
            // old-style and new-style user search together
            Settings.builder().put(base.build()).put(ConfigConstants.LDAP_AUTHC_USERBASE, "ou=people,o=TEST").build(),
            Settings.builder().put(base.build()).put(ConfigConstants.FOLLOW_REFERRALS, "not-a-boolean").build(),
            Settings.builder().put(base.build()).put(ConfigConstants.LDAP_CUSTOM_ATTR_MAXVAL_LEN, "not-a-number").build()
        );
        final Set<Thread> threadsBefore = ldapPoolThreads();

        for (Settings settings : invalidSettings) {
            Assert.assertThrows(RuntimeException.class, () -> new LDAPAuthenticationBackend2(settings, null));
        }
        // custom_attr_maxval_len is read by the authentication backend only
        for (Settings settings : invalidSettings.subList(0, 2)) {
            Assert.assertThrows(RuntimeException.class, () -> new LDAPAuthorizationBackend2(settings, null));
        }

        Set<Thread> leftBehind = ldapPoolThreads();
        leftBehind.removeAll(threadsBefore);
        for (int i = 0; i < 50 && !leftBehind.isEmpty(); i++) {
            Thread.sleep(100);
            leftBehind = ldapPoolThreads();
            leftBehind.removeAll(threadsBefore);
        }
        assertThat("connection pool threads left by failed constructors", leftBehind, is(Set.of()));
    }

    @Test
    public void testFailedConstructorKeepsTheOriginalCauseWhenCleanupFails() {
        // userbase together with users.* fails after the pool is created; destroy() then fails too
        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put(ConfigConstants.LDAP_AUTHC_USERBASE, "ou=people,o=TEST")
            .build();

        final RuntimeException authenticationFailure = Assert.assertThrows(
            RuntimeException.class,
            () -> new LDAPAuthenticationBackend2(settings, null) {
                @Override
                public void destroy() {
                    super.destroy();
                    throw new IllegalStateException("cleanup failed");
                }
            }
        );
        final RuntimeException authorizationFailure = Assert.assertThrows(
            RuntimeException.class,
            () -> new LDAPAuthorizationBackend2(settings, null) {
                @Override
                public void destroy() {
                    super.destroy();
                    throw new IllegalStateException("cleanup failed");
                }
            }
        );

        for (RuntimeException failure : List.of(authenticationFailure, authorizationFailure)) {
            assertThat(failure.getMessage(), containsString("Both old-style and new-style configuration"));
            assertThat(failure.getSuppressed().length, is(1));
            assertThat(failure.getSuppressed()[0].getMessage(), is("cleanup failed"));
        }
    }

    /** The pool's maintenance thread and the reader thread of each open LDAP connection. */
    private static Set<Thread> ldapPoolThreads() {
        final Set<Thread> result = new HashSet<>();
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.isAlive() && thread.getName().startsWith("ldaptive-")) {
                result.add(thread);
            }
        }
        return result;
    }

    @Test
    public void testLdapAuthorization() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.search", "(uniqueMember={0})")
            // .put("plugins.security.authentication.authorization.ldap.userrolename",
            // "(uniqueMember={0})")
            .build();

        AuthenticationContext context = ctx("jacksonm", "secret");

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);

        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
        assertThat(user.getRoles().size(), is(2));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(0), is("ceo"));
        assertThat(context.getContextData(LdapEntry.class).orElseThrow().getDn(), is(user.getName()));
    }

    @Test
    public void testLdapAuthorizationReturnAttributes() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.search", "(uniqueMember={0})")
            .putList(ConfigConstants.LDAP_RETURN_ATTRIBUTES, "mail", "cn", "uid")
            .build();

        AuthenticationContext context = ctx("jacksonm", "secret");

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        user = backends.track(new LDAPAuthorizationBackend2(settings, null)).addRoles(user, context);

        final String[] attributes = context.getContextData(LdapEntry.class).orElseThrow().getAttributeNames();

        Assert.assertNotNull(user);
        assertThat(attributes.length, is(3));
        Assert.assertTrue(Arrays.asList(attributes).contains("mail"));
        Assert.assertTrue(Arrays.asList(attributes).contains("cn"));
        Assert.assertTrue(Arrays.asList(attributes).contains("uid"));
    }

    @Test
    public void testLdapAuthenticationReferral() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        try (LdapHelper ldap = LdapHelper.owning(new LDAPConnectionFactoryFactory(settings, null).createBasicConnectionFactory())) {
            final LdapEntry ref1 = ldap.lookup("cn=Ref1,ou=people,o=TEST", ReturnAttributes.ALL_USER.value(), true);
            assertThat(ref1.getDn(), is("cn=refsolved,ou=people,o=TEST"));

        }

    }

    @Test
    public void testLdapDontFollowReferrals() throws Exception {

        final Settings settings = Settings.builder()
            .putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put(ConfigConstants.LDAP_AUTHC_USERSEARCH, "(uid={0})")
            .put(ConfigConstants.FOLLOW_REFERRALS, false)
            .build();

        try (LdapHelper ldap = LdapHelper.owning(LDAPAuthorizationBackend.getConnectionFactory(settings, null))) {
            // If following is off then should fail to return the result provided by following
            final LdapEntry ref1 = ldap.lookup(
                "cn=Ref1,ou=people,o=TEST",
                ReturnAttributes.ALL_USER.value(),
                settings.getAsBoolean(ConfigConstants.FOLLOW_REFERRALS, ConfigConstants.FOLLOW_REFERRALS_DEFAULT)
            );
            Assert.assertNull(ref1);

        }
    }

    @Test
    public void testLdapEscape() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.search", "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_USERROLENAME, "description") // no memberOf OID
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .build();

        AuthenticationContext context = ctx("ssign", "ssignsecret");

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Special\\, Sign,ou=people,o=TEST"));
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);
        assertThat(user.getName(), is("cn=Special\\, Sign,ou=people,o=TEST"));
        assertThat(user.getRoles().size(), is(4));
        Assert.assertTrue(user.getRoles().toString().contains("ceo"));
    }

    @Test
    public void testLdapAuthorizationRoleSearchUsername() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(cn={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.search", "(uniqueMember=cn={1},ou=people,o=TEST)")
            .build();

        AuthenticationContext context = ctx("Michael Jackson", "secret");

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        Assert.assertNotNull(user);
        assertThat(context.getContextData(LdapEntry.class).orElseThrow().getDn(), is("cn=Michael Jackson,ou=people,o=TEST"));
        assertThat(user.getRoles().size(), is(2));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(0), is("ceo"));
    }

    @Test
    public void testLdapAuthorizationOnly() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.search", "(uniqueMember={0})")
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("jacksonm"), ctx("jacksonm", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("jacksonm"));
        assertThat(user.getRoles().size(), is(2));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(0), is("ceo"));
    }

    @Test
    public void testLdapAuthorizationNested() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(uniqueMember={0})")
            .putList(ConfigConstants.LDAP_AUTHZ_EXCLUDE_ROLES, List.of("nested2"))
            .build();

        User user = backends.track(new LDAPAuthorizationBackend2(settings, null)).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(3));
        Assert.assertTrue(user.getRoles().contains("nested1"));
        Assert.assertFalse(user.getRoles().contains("nested2"));
    }

    @Test
    public void testLdapAuthorizationNestedFilter() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(uniqueMember={0})")
            .putList(ConfigConstants.LDAP_AUTHZ_NESTEDROLEFILTER, "cn=nested2,ou=groups,o=TEST")
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(2));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(0), is("ceo"));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(1), is("nested2"));
    }

    @Test
    public void testLdapAuthorizationDnNested() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "dn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(uniqueMember={0})")
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(4));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(1), is("cn=nested1,ou=groups,o=TEST"));
    }

    @Test
    public void testLdapAuthorizationDn() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "dn")
            .put(ConfigConstants.LDAP_AUTHC_USERNAME_ATTRIBUTE, "UID")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, false)
            .put("roles.g1.search", "(uniqueMember={0})")
            .build();

        AuthenticationContext context = ctx("jacksonm", "secret");
        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("jacksonm"));
        assertThat(user.getRoles().size(), is(2));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(0), is("cn=ceo,ou=groups,o=TEST"));
    }

    @Test
    public void testLdapAuthenticationUserNameAttribute() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.base", "ou=people,o=TEST")
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAP_AUTHC_USERNAME_ATTRIBUTE, "uid")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("jacksonm"));
    }

    @Test
    public void testLdapAuthenticationStartTLS() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAPS_ENABLE_START_TLS, true)
            .put(SSLConfigConstants.SECURITY_SSL_TRANSPORT_TRUSTSTORE_FILEPATH, FileHelper.resolveStore("ldap/truststore").path())
            .put("path.home", ".")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testLdapAuthorizationSkipUsers() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.search", "(uniqueMember={0})")
            .putList(ConfigConstants.LDAP_AUTHZ_SKIP_USERS, "cn=Michael Jackson,ou*people,o=TEST")
            .build();

        AuthenticationContext context = ctx("jacksonm", "secret");

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
        assertThat(user.getRoles().size(), is(0));
        assertThat(context.getContextData(LdapEntry.class).orElseThrow().getDn(), is(user.getName()));
    }

    @Test
    public void testLdapAuthorizationNestedAttr() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_USERROLENAME, "description") // no memberOf OID
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH_ENABLED, true)
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(8));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(4), is("nested3"));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(7), is("rolemo4"));
    }

    @Test
    public void testLdapAuthorizationNestedAttrFilter() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_USERROLENAME, "description") // no memberOf OID
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH_ENABLED, true)
            .putList(ConfigConstants.LDAP_AUTHZ_NESTEDROLEFILTER, "cn=rolemo4*")
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(6));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(4), is("role2"));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(2), is("nested1"));

    }

    @Test
    public void testLdapAuthorizationNestedAttrFilterAll() {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_USERROLENAME, "description") // no memberOf OID
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH_ENABLED, true)
            .putList(ConfigConstants.LDAP_AUTHZ_NESTEDROLEFILTER, "*")
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(4));
    }

    @Test
    public void testLdapAuthorizationNestedAttrFilterAllEqualsNestedFalse() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, false) // -> same like
                                                                         // putList(ConfigConstants.LDAP_AUTHZ_NESTEDROLEFILTER,
                                                                         // "*")
            .put("roles.g1.search", "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_USERROLENAME, "description") // no memberOf OID
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH_ENABLED, true)
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(4));

    }

    @Test
    public void testLdapAuthorizationNestedAttrNoRoleSearch() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "unused")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(((unused")
            .put(ConfigConstants.LDAP_AUTHZ_USERROLENAME, "description") // no memberOf OID
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH_ENABLED, false)
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spock"), ctx("spock", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("spock"));
        assertThat(user.getRoles().size(), is(3));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(1), is("nested3"));
        assertThat(new ArrayList<>(new TreeSet<>(user.getRoles())).get(2), is("rolemo4"));
    }

    @Test
    public void testCustomAttributes() throws Exception {

        Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
        assertThat(user.getCustomAttributesMap().toString(), user.getCustomAttributesMap().size(), is(16));
        Assert.assertFalse(
            user.getCustomAttributesMap().toString(),
            user.getCustomAttributesMap().keySet().contains("attr.ldap.userpassword")
        );

        settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put(ConfigConstants.LDAP_CUSTOM_ATTR_MAXVAL_LEN, 0)
            .build();

        user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));

        assertThat(user.getCustomAttributesMap().toString(), user.getCustomAttributesMap().size(), is(2));

        settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .putList(ConfigConstants.LDAP_CUSTOM_ATTR_WHITELIST, "*objectclass*", "entryParentId")
            .build();

        user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));

        assertThat(user.getCustomAttributesMap().toString(), user.getCustomAttributesMap().size(), is(2));

    }

    @Test
    public void testLdapAuthorizationNonDNRoles() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.search", "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_USERROLENAME, "description, ou") // no memberOf OID
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH_ENABLED, true)
            .build();

        User user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("nondnroles"), ctx("nondnroles", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("nondnroles"));
        assertThat(user.getRoles().size(), is(5));
        Assert.assertTrue("Roles do not contain non-LDAP role 'kibanauser'", user.getRoles().contains("kibanauser"));
        Assert.assertTrue("Roles do not contain non-LDAP role 'humanresources'", user.getRoles().contains("humanresources"));
        Assert.assertTrue("Roles do not contain LDAP role 'dummyempty'", user.getRoles().contains("dummyempty"));
        Assert.assertTrue("Roles do not contain non-LDAP role 'role2'", user.getRoles().contains("role2"));
        Assert.assertTrue(
            "Roles do not contain non-LDAP role 'anotherrole' from second role name",
            user.getRoles().contains("anotherrole")
        );
    }

    @Test
    public void testChainedLdapAuthentication1() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("users.u2.search", "(uid={0})")
            .put("users.u2.base", "ou=people2,o=TEST")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
    }

    @Test
    public void testChainedLdapAuthentication2() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("users.u2.search", "(uid={0})")
            .put("users.u2.base", "ou=people2,o=TEST")
            .build();

        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("presleye", "secret"));
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Elvis Presley,ou=people2,o=TEST"));
    }

    @Test(expected = OpenSearchSecurityException.class)
    public void testChainedLdapAuthenticationDuplicate() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put(ConfigConstants.LDAP_SEARCH_ALL_BASES, true)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put("users.u2.search", "(uid={0})")
            .put("users.u2.base", "ou=people2,o=TEST")
            .build();

        backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(ctx("jacksonm", "secret"));

        // Fails with OpenSearchSecurityException because two possible instances are
        // found
    }

    @Test
    public void testChainedLdapExists() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u2.search", "(uid={0})")
            .put("users.u2.base", "ou=people2,o=TEST")
            .build();

        final LDAPAuthenticationBackend2 lbe = backends.track(new LDAPAuthenticationBackend2(settings, null));
        Assert.assertTrue(lbe.impersonate(new User("jacksonm")).isPresent());
        Assert.assertTrue(lbe.impersonate(new User("presleye")).isPresent());
        Assert.assertFalse(lbe.impersonate(new User("doesnotexist")).isPresent());
    }

    @Test
    public void testChainedLdapAuthorization() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "127.0.0.1:4", "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put("roles.g1.search", "(uniqueMember={0})")
            .put("roles.g2.base", "ou=groups2,o=TEST")
            .put("roles.g2.search", "(uniqueMember={0})")
            .build();

        AuthenticationContext context = ctx("jacksonm", "secret");
        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Michael Jackson,ou=people,o=TEST"));
        assertThat(user.getRoles().size(), is(3));

        Assert.assertTrue(user.getRoles().contains("ceo"));
        Assert.assertTrue(user.getRoles().contains("king"));
        Assert.assertTrue(user.getRoles().contains("role2"));

        assertThat(context.getContextData(LdapEntry.class).orElseThrow().getDn(), is(user.getName()));
    }

    @Test
    public void testCrossChainedLdapAuthorization() throws Exception {

        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people2,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put("roles.g1.search", "(uniqueMember={0})")
            .put("roles.g2.base", "ou=groups2,o=TEST")
            .put("roles.g2.search", "(uniqueMember={0})")
            .build();

        AuthenticationContext context = ctx("mercuryf", "secret");
        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("cn=Freddy Mercury,ou=people2,o=TEST"));
        assertThat(user.getRoles().size(), is(1));

        Assert.assertTrue(user.getRoles().contains("crossnested2"));
        // The user is NOT in crossnested1!
    }

    @Test
    public void testNestedRolesInCycleAreSearchedOnce() throws Exception {
        final List<String> searchedGroups;
        try (NestedRoleSearchRecorder recorder = NestedRoleSearchRecorder.record(LDAPAuthorizationBackend2.class)) {
            assertThat(nestedRolesWithTwoRoleBases("cycleuser"), containsInAnyOrder("cyclea", "cycleb"));
            searchedGroups = recorder.searchedGroups();
        }
        assertThat(searchedGroups, containsInAnyOrder("cn=cyclea,ou=groups,o=TEST", "cn=cycleb,ou=groups,o=TEST"));
    }

    @Test
    public void testNestedRoleReachedThroughTwoPathsIsSearchedOnce() throws Exception {
        final List<String> searchedGroups;
        try (NestedRoleSearchRecorder recorder = NestedRoleSearchRecorder.record(LDAPAuthorizationBackend2.class)) {
            assertThat(
                nestedRolesWithTwoRoleBases("diamonduser"),
                containsInAnyOrder("diamondbottom", "diamondleft", "diamondright", "diamondtop")
            );
            searchedGroups = recorder.searchedGroups();
        }
        assertThat(
            searchedGroups,
            containsInAnyOrder(
                "cn=diamondbottom,ou=groups,o=TEST",
                "cn=diamondleft,ou=groups,o=TEST",
                "cn=diamondright,ou=groups,o=TEST",
                "cn=diamondtop,ou=groups,o=TEST"
            )
        );
    }

    private Set<String> nestedRolesWithTwoRoleBases(final String username) throws Exception {
        final Settings settings = createBaseSettings().putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put("users.u1.search", "(uid={0})")
            .put("users.u1.base", "ou=people,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "cn")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .put("roles.g1.base", "ou=groups,o=TEST")
            .put("roles.g1.search", "(uniqueMember={0})")
            .put("roles.g2.base", "ou=groups2,o=TEST")
            .put("roles.g2.search", "(uniqueMember={0})")
            .build();

        final User user = backends.track(new LDAPAuthorizationBackend2(settings, null))
            .addRoles(new User(username), ctx(username, username));
        Assert.assertNotNull(user);
        return user.getRoles();
    }

    @Test
    public void testLdapAuthorizationNonDNEntry() throws Exception {

        final Settings settings = Settings.builder()
            .putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put(ConfigConstants.LDAP_AUTHC_USERSEARCH, "(uid={0})")
            .put(ConfigConstants.LDAP_AUTHC_USERBASE, "ou=people,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLEBASE, "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "description")
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH, "(uniqueMember={0})")
            .build();

        User user = backends.track(new LDAPAuthorizationBackend2(settings, null)).addRoles(new User("jacksonm"), ctx("jacksonm", "secret"));

        Assert.assertNotNull(user);
        assertThat(user.getName(), is("jacksonm"));
        assertThat(user.getRoles().size(), is(2));
        MatcherAssert.assertThat(user.getRoles(), hasItem("ceo-ceo"));
    }

    @Test
    public void testLdapSpecial186() throws Exception {

        final Settings settings = Settings.builder()
            .putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put(ConfigConstants.LDAP_AUTHC_USERSEARCH, "(uid={0})")
            .put(ConfigConstants.LDAP_AUTHC_USERBASE, "ou=people,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLEBASE, "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "description")
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH, "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .build();

        AuthenticationContext context = ctx("spec186", "spec186");
        User user = new LDAPAuthenticationBackend(settings, null).authenticate(context);
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("CN=AA BB/CC (DD) my\\, company end\\=with\\=whitespace\\ ,ou=people,o=TEST"));
        assertThat(
            context.getContextData(LdapEntry.class).orElseThrow().getAttribute("cn").getStringValue(),
            is("AA BB/CC (DD) my, company end=with=whitespace ")
        );
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        assertThat(user.getRoles().size(), is(3));
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLEx(186n) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186nn) consists of\\, special="));

        user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spec186"), context);
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLEx(186n) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186nn) consists of\\, special="));

        user = new LDAPAuthorizationBackend(settings, null).addRoles(
            new User("CN=AA BB/CC (DD) my\\, company end\\=with\\=whitespace\\ ,ou=people,o=TEST"),
            context
        );
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLEx(186n) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186nn) consists of\\, special="));

        user = new LDAPAuthorizationBackend(settings, null).addRoles(
            new User("CN=AA BB\\/CC (DD) my\\, company end\\=with\\=whitespace\\ ,ou=people,o=TEST"),
            context
        );
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLEx(186n) consists of\\, special="));
        Assert.assertTrue(user.getRoles().toString().contains("ROLE/(186nn) consists of\\, special="));
    }

    @Test
    public void testLdapSpecial186_2() throws Exception {

        final Settings settings = Settings.builder()
            .putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put(ConfigConstants.LDAP_AUTHC_USERSEARCH, "(uid={0})")
            .put(ConfigConstants.LDAP_AUTHC_USERBASE, "ou=people,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLEBASE, "ou=groups,o=TEST")
            .put(ConfigConstants.LDAP_AUTHZ_ROLENAME, "dn")
            .put(ConfigConstants.LDAP_AUTHZ_ROLESEARCH, "(uniqueMember={0})")
            .put(ConfigConstants.LDAP_AUTHZ_RESOLVE_NESTED_ROLES, true)
            .build();

        AuthenticationContext context = ctx("spec186", "spec186");
        User user = new LDAPAuthenticationBackend(settings, null).authenticate(context);
        Assert.assertNotNull(user);
        assertThat(user.getName(), is("CN=AA BB/CC (DD) my\\, company end\\=with\\=whitespace\\ ,ou=people,o=TEST"));
        assertThat(
            context.getContextData(LdapEntry.class).orElseThrow().getAttribute("cn").getStringValue(),
            is("AA BB/CC (DD) my, company end=with=whitespace ")
        );
        user = new LDAPAuthorizationBackend(settings, null).addRoles(user, context);

        assertThat(user.getRoles().size(), is(3));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186n) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186nn) consists of\\, special\\=chars\\ "));

        user = new LDAPAuthorizationBackend(settings, null).addRoles(new User("spec186"), context);
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186n) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186nn) consists of\\, special\\=chars\\ "));

        user = new LDAPAuthorizationBackend(settings, null).addRoles(
            new User("CN=AA BB/CC (DD) my\\, company end\\=with\\=whitespace\\ ,ou=people,o=TEST"),
            context
        );
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186n) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186nn) consists of\\, special\\=chars\\ "));

        user = new LDAPAuthorizationBackend(settings, null).addRoles(
            new User("CN=AA BB\\/CC (DD) my\\, company end\\=with\\=whitespace\\ ,ou=people,o=TEST"),
            context
        );
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186n) consists of\\, special\\=chars\\ "));
        Assert.assertTrue(user.getRoles().toString().contains("cn=ROLE/(186nn) consists of\\, special\\=chars\\ "));
    }

    @Test
    public void testOperationalAttributes() throws Exception {

        final Settings settings = Settings.builder()
            .putList(ConfigConstants.LDAP_HOSTS, "localhost:" + ldapPort)
            .put(ConfigConstants.LDAP_AUTHC_USERSEARCH, "(uid={0})")
            .build();

        AuthenticationContext context = ctx("jacksonm", "secret");
        User user = backends.track(new LDAPAuthenticationBackend2(settings, null)).authenticate(context);
        Assert.assertNotNull(user);
        LdapAttribute operationAttribute = context.getContextData(LdapEntry.class).orElseThrow().getAttribute("entryUUID");
        Assert.assertNotNull(operationAttribute);
        Assert.assertNotNull(operationAttribute.getStringValue());
        Assert.assertTrue(operationAttribute.getStringValue().length() > 10);
        Assert.assertTrue(operationAttribute.getStringValue().split("-").length == 5);
    }

    @AfterClass
    public static void tearDown() throws Exception {

        if (ldapServer != null) {
            ldapServer.stop();
        }

    }

    static AuthenticationContext ctx(String userName, String password) {
        return new AuthenticationContext(new AuthCredentials(userName, password.getBytes(StandardCharsets.UTF_8)));
    }
}
