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

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Optional;

import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.configuration.ConfigurationRepository;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.hasher.PasswordHasherFactory;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.user.UserFilterType;
import org.opensearch.security.user.UserService;
import org.opensearch.transport.client.Client;

import org.mockito.Mock;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.dataformat.yaml.YAMLFactory;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.Assert.assertNotEquals;

@RunWith(com.carrotsearch.randomizedtesting.RandomizedRunner.class)
@ThreadLeakScope(ThreadLeakScope.Scope.NONE)
public class UserServiceUnitTests {
    SecurityDynamicConfiguration<?> config;
    @Mock
    ClusterService clusterService;
    @Mock
    ConfigurationRepository configurationRepository;
    @Mock
    Client client;
    UserService userService;

    final int SERVICE_ACCOUNTS_IN_SETTINGS = 1;
    final int INTERNAL_ACCOUNTS_IN_SETTINGS = 67;
    String serviceAccountUsername = "bug.99";
    String internalAccountUsername = "sarek";

    @Before
    public void setup() throws Exception {
        String usersYmlFile = "./internal_users.yml";
        Settings settings = Settings.builder().put(PasswordHasherFactory.ALGORITHM.getKey(), PasswordHasherFactory.BCRYPT).build();
        PasswordHasher passwordHasher = PasswordHasherFactory.createPasswordHasher(settings);
        userService = new UserService(clusterService, configurationRepository, passwordHasher, settings, client);
        config = readConfigFromYml(usersYmlFile, CType.INTERNALUSERS);
    }

    @Test
    public void testServiceUserTypeFilter() {

        userService.includeAccountsIfType(config, UserFilterType.SERVICE);
        assertThat(config.getCEntries().size(), is(SERVICE_ACCOUNTS_IN_SETTINGS));
        assertThat(true, is(config.getCEntries().containsKey(serviceAccountUsername)));
        assertThat(false, is(config.getCEntries().containsKey(internalAccountUsername)));

    }

    @Test
    public void testInternalUserTypeFilter() {
        userService.includeAccountsIfType(config, UserFilterType.INTERNAL);
        assertThat(config.getCEntries().size(), is(INTERNAL_ACCOUNTS_IN_SETTINGS));
        assertThat(false, is(config.getCEntries().containsKey(serviceAccountUsername)));
        assertThat(true, is(config.getCEntries().containsKey(internalAccountUsername)));

    }

    @Test
    public void testAnyUserTypeFilter() {
        userService.includeAccountsIfType(config, UserFilterType.ANY);
        assertThat(config.getCEntries().size(), is(INTERNAL_ACCOUNTS_IN_SETTINGS + SERVICE_ACCOUNTS_IN_SETTINGS));
        assertThat(true, is(config.getCEntries().containsKey(serviceAccountUsername)));
        assertThat(true, is(config.getCEntries().containsKey(internalAccountUsername)));
    }

    private SecurityDynamicConfiguration<?> readConfigFromYml(String file, CType<?> cType) throws Exception {
        final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());
        final String TEST_RESOURCE_RELATIVE_PATH = "../../resources/test/";

        final String adjustedFilePath = TEST_RESOURCE_RELATIVE_PATH + file;
        JsonNode jsonNode = YAML.readTree(Files.readString(new File(adjustedFilePath).toPath(), StandardCharsets.UTF_8));
        int configVersion = 1;

        if (jsonNode.get("_meta") != null) {
            assertThat(cType.toLCString(), is(jsonNode.get("_meta").get("type").asText()));
            configVersion = jsonNode.get("_meta").get("config_version").asInt();
        }
        return SecurityDynamicConfiguration.fromNode(jsonNode, cType, configVersion, 0, 0);
    }

    @Test
    public void restrictedFromUsername() {
        final var restricted = Optional.of("The account name must not contain ':', '*' or '?', and must not start and end with '/'.");
        assertThat(UserService.restrictedFromUsername("aaaa"), is(Optional.empty()));
        // ':' and the names that are patterns in a role mapping "users" entry: wildcards, and a name enclosed in '/' (a regular
        // expression). A lone "/" is included because it fails to compile as a regular expression. Encoded forms are decoded first.
        for (final String name : List.of("aaaa:bbb", "aaaa*", "aa?aa", "/aaaa/", "/a.b+/", "//", "/", "aaaa%2A", "aaaa%3Abbb")) {
            assertThat(UserService.restrictedFromUsername(name), is(restricted));
        }
        // A '/' that does not both start and end the name, and regex characters without the enclosing slashes, are ordinary.
        for (final String name : List.of("a/b", "/aaaa", "aaaa/", "a.b+c")) {
            assertThat(UserService.restrictedFromUsername(name), is(Optional.empty()));
        }
    }

    /** Length window {@link UserService#generatePassword()} draws from; FIPS raises the floor. */
    protected int getMinGeneratedPasswordLength() {
        return 8;
    }

    protected int getMaxGeneratedPasswordLength() {
        return 15;
    }

    @Test
    public void testGeneratedPasswordContents() {
        final int min = getMinGeneratedPasswordLength();
        final int max = getMaxGeneratedPasswordLength();
        char[] password = UserService.generatePassword();
        assertThat(password.length >= min && password.length <= max, is(true));
        assertThat(new String(password).chars().anyMatch(Character::isLowerCase), is(true));
        assertThat(new String(password).chars().anyMatch(Character::isUpperCase), is(true));
        assertThat(new String(password).chars().anyMatch(Character::isDigit), is(true));

        char[] password2 = UserService.generatePassword();
        assertNotEquals(new String(password), new String(password2));
    }

}
