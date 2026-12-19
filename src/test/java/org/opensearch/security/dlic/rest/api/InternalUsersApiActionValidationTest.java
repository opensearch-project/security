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

    @Test
    public void keepsStoredAuditFieldsWhileSomeNodeLacksThem() throws Exception {
        someNodeLacksAuditFields();
        final var existing = new InternalUserV7();
        existing.setHash(passwordHasher.hash("aaaaaa".toCharArray()));
        existing.setCreated_at("2026-01-01T00:00:00Z");
        existing.setPassword_changed_at("2026-02-01T00:00:00Z");
        when(configuration.exists("some_user")).thenReturn(true);
        Mockito.<Object>when(configuration.getCEntry("some_user")).thenReturn(existing);

        final var content = objectMapper.createObjectNode().put("description", "changed").put("created_at", "1999-01-01T00:00:00Z");
        final var securityConfiguration = SecurityConfiguration.of(content, "some_user", configuration);
        final var result = createInternalUsersApiAction().createEndpointValidator().onConfigChange(securityConfiguration);

        assertThat(result.status(), is(RestStatus.OK));
        assertThat(content.get("created_at").asText(), is("2026-01-01T00:00:00Z"));
        assertThat(content.get("password_changed_at").asText(), is("2026-02-01T00:00:00Z"));
    }

    @Test
    public void writesNoAuditFieldsForNewUserWhileSomeNodeLacksThem() throws Exception {
        someNodeLacksAuditFields();
        final var content = objectMapper.createObjectNode().put("password", "aaaaaa").put("created_at", "1999-01-01T00:00:00Z");
        final var securityConfiguration = SecurityConfiguration.of(content, "some_user", configuration);
        final var result = createInternalUsersApiAction().createEndpointValidator().onConfigChange(securityConfiguration);

        assertThat(result.status(), is(RestStatus.OK));
        assertFalse(content.has("created_at"));
        assertFalse(content.has("password_changed_at"));
    }

    @Test
    public void replacePasswordWithHash() throws Exception {
        allNodesSupportAuditFields();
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
        assertTrue(securityConfiguration.requestContent().has("created_at"));
        assertTrue(securityConfiguration.requestContent().has("password_changed_at"));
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
