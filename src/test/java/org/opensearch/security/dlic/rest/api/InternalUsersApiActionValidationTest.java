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

package org.opensearch.security.dlic.rest.api;

import java.io.IOException;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.configuration.ConfigurationMap;
import org.opensearch.security.dlic.rest.validation.ValidationResult;
import org.opensearch.security.hasher.PasswordHasherFactory;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.InternalUserV7;
import org.opensearch.security.securityconf.impl.v7.RoleV7;
import org.opensearch.security.user.UserService;

import org.mockito.Mock;
import org.mockito.Mockito;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.Mockito.when;

public class InternalUsersApiActionValidationTest extends AbstractApiActionValidationTest {

    @Mock
    UserService userService;

    @Mock
    SecurityDynamicConfiguration<?> configuration;

    @Before
    public void setupRolesAndMappings() throws IOException {
        setupRolesConfiguration();

        final var allClusterPermissions = new RoleV7();
        allClusterPermissions.setCluster_permissions(List.of("*"));
        final var c = rolesConfiguration;
        c.putCEntry("some_role_with_reserved_mapping", allClusterPermissions);
        c.putCEntry("some_role_with_hidden_mapping", allClusterPermissions);

        final var objectMapper = DefaultObjectMapper.objectMapper();
        final var config = objectMapper.createObjectNode();
        config.set("_meta", objectMapper.createObjectNode().put("type", CType.ROLESMAPPING.toLCString()).put("config_version", 2));
        config.set("kibana_read_only", objectMapper.createObjectNode());
        config.set("some_hidden_role", objectMapper.createObjectNode());
        config.set("all_access", objectMapper.createObjectNode());
        config.set("regular_role", objectMapper.createObjectNode());

        config.set("some_role_with_reserved_mapping", objectMapper.createObjectNode().put("reserved", true));
        config.set("some_role_with_hidden_mapping", objectMapper.createObjectNode().put("hidden", true));

        final var rolesMappingConfiguration = SecurityDynamicConfiguration.fromJson(
            objectMapper.writeValueAsString(config),
            CType.ROLESMAPPING,
            2,
            1,
            1
        );
        when(configurationRepository.getConfigurationsFromIndex(List.of(CType.ROLESMAPPING), false)).thenReturn(
            ConfigurationMap.of(rolesMappingConfiguration)
        );
    }

    private InternalUserV7 existingUserWithSystemAttributes() {
        final var existing = new InternalUserV7();
        existing.setHash(passwordHasher.hash("aaaaaa".toCharArray()));
        existing.putAttribute(InternalUserV7.CREATED_AT_ATTRIBUTE, "2026-01-01T00:00:00Z");
        existing.putAttribute(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE, "2026-02-01T00:00:00Z");
        when(configuration.exists("some_user")).thenReturn(true);
        Mockito.<Object>when(configuration.getCEntry("some_user")).thenReturn(existing);
        return existing;
    }

    @Test
    public void keepsSystemAttributesAndDiscardsClientSuppliedOnes() throws Exception {
        withDefaultClusterSettings();
        existingUserWithSystemAttributes();
        final var content = objectMapper.createObjectNode().put("description", "changed");
        content.putObject("attributes")
            .put("department", "engineering")
            .put(InternalUserV7.CREATED_AT_ATTRIBUTE, "1999-01-01T00:00:00Z")
            .put("_system.other", "forged");
        final var securityConfiguration = SecurityConfiguration.of(content, "some_user", configuration);
        final var result = createInternalUsersApiAction().createEndpointValidator().onConfigChange(securityConfiguration);

        assertThat(result.status(), is(RestStatus.OK));
        final var attributes = content.get("attributes");
        assertThat(attributes.get("department").asText(), is("engineering"));
        assertThat(attributes.get(InternalUserV7.CREATED_AT_ATTRIBUTE).asText(), is("2026-01-01T00:00:00Z"));
        assertThat(attributes.get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(), is("2026-02-01T00:00:00Z"));
        assertFalse(attributes.has("_system.other"));
    }

    @Test
    public void passwordChangeOnlyMovesPasswordChangedAt() throws Exception {
        withDefaultClusterSettings();
        existingUserWithSystemAttributes();
        final var content = objectMapper.createObjectNode().put("password", "bbbbbb");
        final var securityConfiguration = SecurityConfiguration.of(content, "some_user", configuration);
        final var result = createInternalUsersApiAction().createEndpointValidator().onConfigChange(securityConfiguration);

        assertThat(result.status(), is(RestStatus.OK));
        final var attributes = content.get("attributes");
        assertThat(attributes.get(InternalUserV7.CREATED_AT_ATTRIBUTE).asText(), is("2026-01-01T00:00:00Z"));
        assertThat(attributes.get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(), not("2026-02-01T00:00:00Z"));
    }

    @Test
    public void serviceAccountKeepsStoredPasswordChangedAt() {
        // a service account gets a new random password on every write, so its hash always differs
        final var existing = new InternalUserV7();
        existing.setHash(passwordHasher.hash("aaaaaa".toCharArray()));
        existing.putAttribute(InternalUserV7.CREATED_AT_ATTRIBUTE, "2026-01-01T00:00:00Z");
        existing.putAttribute(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE, "2026-02-01T00:00:00Z");
        final var content = objectMapper.createObjectNode().put("hash", passwordHasher.hash("bbbbbb".toCharArray()));
        content.putObject("attributes").put("service", "true");

        InternalUsersApiAction.stampTimestamps(content, existing, "1797390028");

        final var attributes = content.get("attributes");
        assertThat(attributes.get(InternalUserV7.CREATED_AT_ATTRIBUTE).asText(), is("2026-01-01T00:00:00Z"));
        assertThat(attributes.get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(), is("2026-02-01T00:00:00Z"));
    }

    @Test
    public void newServiceAccountGetsBothSystemAttributes() {
        final var content = objectMapper.createObjectNode().put("hash", passwordHasher.hash("bbbbbb".toCharArray()));
        content.putObject("attributes").put("service", "true");

        InternalUsersApiAction.stampTimestamps(content, null, "1797390028");

        final var attributes = content.get("attributes");
        assertThat(attributes.get(InternalUserV7.CREATED_AT_ATTRIBUTE).asText(), is("1797390028"));
        assertThat(attributes.get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(), is("1797390028"));
    }

    // A user from internal_users.yml, bootstrapped or uploaded with securityadmin, was never stamped.
    private InternalUserV7 userFromTheYamlFile() {
        final var user = new InternalUserV7();
        user.setHash(passwordHasher.hash("aaaaaa".toCharArray()));
        return user;
    }

    @Test
    public void userFromTheYamlFileStaysWithoutSystemAttributesOnAnUnrelatedUpdate() {
        final var existing = userFromTheYamlFile();
        final var content = objectMapper.createObjectNode().put("hash", existing.getHash());

        InternalUsersApiAction.stampTimestamps(content, existing, "1797390028");

        final var attributes = content.get("attributes");
        assertFalse(attributes.has(InternalUserV7.CREATED_AT_ATTRIBUTE));
        assertFalse(attributes.has(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE));
    }

    @Test
    public void passwordChangeOfAUserFromTheYamlFileSetsOnlyPasswordChangedAt() {
        final var existing = userFromTheYamlFile();
        final var content = objectMapper.createObjectNode().put("hash", passwordHasher.hash("bbbbbb".toCharArray()));

        InternalUsersApiAction.stampTimestamps(content, existing, "1797390028");

        // the creation time is not known, it is not made up
        final var attributes = content.get("attributes");
        assertFalse(attributes.has(InternalUserV7.CREATED_AT_ATTRIBUTE));
        assertThat(attributes.get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(), is("1797390028"));
    }

    @Test
    public void attributeNamedServiceThatIsNotTrueIsNotAServiceAccount() {
        final var existing = new InternalUserV7();
        existing.setHash(passwordHasher.hash("aaaaaa".toCharArray()));
        existing.putAttribute(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE, "2026-02-01T00:00:00Z");
        final var content = objectMapper.createObjectNode().put("hash", passwordHasher.hash("bbbbbb".toCharArray()));
        content.putObject("attributes").put("service", "false");

        InternalUsersApiAction.stampTimestamps(content, existing, "1797390028");

        assertThat(content.get("attributes").get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(), is("1797390028"));
    }

    @Test
    public void stampsUserWhoseStoredAttributesAreNull() {
        final var existing = new InternalUserV7();
        existing.setHash(passwordHasher.hash("aaaaaa".toCharArray()));
        existing.setAttributes(null);
        final var content = objectMapper.createObjectNode().put("hash", passwordHasher.hash("bbbbbb".toCharArray()));

        InternalUsersApiAction.stampTimestamps(content, existing, "1797390028");

        final var attributes = content.get("attributes");
        assertFalse(attributes.has(InternalUserV7.CREATED_AT_ATTRIBUTE));
        assertThat(attributes.get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(), is("1797390028"));
    }

    @Test
    public void stampsEpochSecondsByDefault() throws Exception {
        withDefaultClusterSettings();
        final var content = objectMapper.createObjectNode().put("password", "aaaaaa");
        final var securityConfiguration = SecurityConfiguration.of(content, "some_user", configuration);
        createInternalUsersApiAction().createEndpointValidator().onConfigChange(securityConfiguration);

        // whole seconds since the epoch, digits only
        assertTrue(content.get("attributes").get(InternalUserV7.CREATED_AT_ATTRIBUTE).asText().matches("\\d{10}"));
    }

    @Test
    public void newUserGetsBothSystemAttributes() throws Exception {
        withDefaultClusterSettings();
        final var content = objectMapper.createObjectNode().put("password", "aaaaaa");
        content.putObject("attributes").put(InternalUserV7.CREATED_AT_ATTRIBUTE, "1999-01-01T00:00:00Z");
        final var securityConfiguration = SecurityConfiguration.of(content, "some_user", configuration);
        final var result = createInternalUsersApiAction().createEndpointValidator().onConfigChange(securityConfiguration);

        assertThat(result.status(), is(RestStatus.OK));
        final var attributes = content.get("attributes");
        assertThat(attributes.get(InternalUserV7.CREATED_AT_ATTRIBUTE).asText(), not("1999-01-01T00:00:00Z"));
        assertThat(
            attributes.get(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE).asText(),
            is(attributes.get(InternalUserV7.CREATED_AT_ATTRIBUTE).asText())
        );
    }

    @Test
    public void replacePasswordWithHash() throws Exception {
        withDefaultClusterSettings();
        final var internalUsersApiActionEndpointValidator = createInternalUsersApiAction().createEndpointValidator();
        final var securityConfiguration = SecurityConfiguration.of(
            objectMapper.createObjectNode().put("password", "aaaaaa"),
            "some_user",
            configuration
        );
        final var result = internalUsersApiActionEndpointValidator.onConfigChange(securityConfiguration);
        assertThat(result.status(), is(RestStatus.OK));
        assertFalse(securityConfiguration.requestContent().has("password"));
        assertTrue(securityConfiguration.requestContent().has("hash"));
        assertTrue(passwordHasher.check("aaaaaa".toCharArray(), securityConfiguration.requestContent().get("hash").asText()));
        assertTrue(securityConfiguration.requestContent().get("attributes").has(InternalUserV7.CREATED_AT_ATTRIBUTE));
        assertTrue(securityConfiguration.requestContent().get("attributes").has(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE));
    }

    @Test
    public void validateAndUpdatePassword() throws Exception {
        final var internalUsersApiAction = createInternalUsersApiAction();

        var result = internalUsersApiAction.validateAndUpdatePassword(
            SecurityConfiguration.of(objectMapper.createObjectNode().set("hash", objectMapper.nullNode()), "aaaa", configuration)
        );
        assertTrue(result.isValid());

        when(configuration.exists("aaaa")).thenReturn(true);
        Mockito.<Object>when(configuration.getCEntry("aaaa")).thenReturn(new InternalUserV7());
        result = internalUsersApiAction.validateAndUpdatePassword(
            SecurityConfiguration.of(objectMapper.createObjectNode(), "aaaa", configuration)
        );
        assertFalse(result.isValid());
        assertThat(result.status(), is(RestStatus.INTERNAL_SERVER_ERROR));
    }

    @Test
    public void validateSecurityRolesWithMutableRolesMappingConfig() throws Exception {
        final var internalUsersApiAction = createInternalUsersApiAction();

        // should ok to set regular role with mutable role mapping
        var userJson = objectMapper.createObjectNode().set("opendistro_security_roles", objectMapper.createArrayNode().add("regular_role"));
        var result = internalUsersApiAction.validateSecurityRoles(SecurityConfiguration.of(userJson, "some_user", configuration));
        assertValidationResultIsValid(result);
        // should be ok to set reserved role with mutable role mapping
        userJson = objectMapper.createObjectNode().set("opendistro_security_roles", objectMapper.createArrayNode().add("kibana_read_only"));
        result = internalUsersApiAction.validateSecurityRoles(SecurityConfiguration.of(userJson, "some_user", configuration));
        assertValidationResultIsValid(result);
        // should be ok to set static role with mutable role mapping
        userJson = objectMapper.createObjectNode().set("opendistro_security_roles", objectMapper.createArrayNode().add("all_access"));
        result = internalUsersApiAction.validateSecurityRoles(SecurityConfiguration.of(userJson, "some_user", configuration));
        assertValidationResultIsValid(result);
        // should not be ok to set hidden role with mutable role mapping
        userJson = objectMapper.createObjectNode().set("opendistro_security_roles", objectMapper.createArrayNode().add("some_hidden_role"));
        result = internalUsersApiAction.validateSecurityRoles(SecurityConfiguration.of(userJson, "some_user", configuration));
        final var errorMessage = xContentToJsonNode(result.errorMessage()).toPrettyString();
        assertThat(errorMessage, allOf(containsString("NOT_FOUND"), containsString("Resource 'some_hidden_role' is not available.")));
    }

    <T> void assertValidationResultIsValid(final ValidationResult<T> result) {
        if (!result.isValid()) {
            fail("Expected valid result, error message: " + xContentToJsonNode(result.errorMessage()).toPrettyString());
        }
    }

    @Test
    public void validateSecurityRolesWithImmutableRolesMappingConfig() throws Exception {
        final var internalUsersApiAction = createInternalUsersApiAction();
        // should not be ok to set role with hidden role mapping
        var userJson = objectMapper.createObjectNode()
            .set("opendistro_security_roles", objectMapper.createArrayNode().add("some_role_with_hidden_mapping"));
        var result = internalUsersApiAction.validateSecurityRoles(SecurityConfiguration.of(userJson, "some_user", configuration));
        assertFalse(result.isValid());
        // should not be ok to set role with reserved role mapping
        userJson = objectMapper.createObjectNode()
            .set("opendistro_security_roles", objectMapper.createArrayNode().add("some_role_with_reserved_mapping"));
        result = internalUsersApiAction.validateSecurityRoles(SecurityConfiguration.of(userJson, "some_user", configuration));
        assertFalse(result.isValid());
    }

    private InternalUsersApiAction createInternalUsersApiAction() {
        return new InternalUsersApiAction(
            clusterService,
            threadPool,
            userService,
            securityApiDependencies,
            PasswordHasherFactory.createPasswordHasher(
                Settings.builder().put(PasswordHasherFactory.ALGORITHM.getKey(), PasswordHasherFactory.BCRYPT).build()
            )
        );
    }

}
