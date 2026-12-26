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
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;

import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.common.Strings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.security.dlic.rest.validation.EndpointValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.DataType;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.FieldConfiguration;
import org.opensearch.security.dlic.rest.validation.ValidationResult;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.securityconf.Hashed;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.InternalUserV7;
import org.opensearch.security.support.SecurityJsonNode;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.user.UserFilterType;
import org.opensearch.security.user.UserService;
import org.opensearch.security.user.UserServiceException;
import org.opensearch.threadpool.ThreadPool;

import tools.jackson.databind.node.ObjectNode;

import static org.opensearch.security.dlic.rest.api.Responses.badRequestMessage;
import static org.opensearch.security.dlic.rest.api.Responses.payload;
import static org.opensearch.security.dlic.rest.support.Utils.OPENDISTRO_API_DEPRECATION_MESSAGE;
import static org.opensearch.security.dlic.rest.support.Utils.addLegacyRoutesPrefix;
import static org.opensearch.security.dlic.rest.support.Utils.addRoutesPrefix;

public class InternalUsersApiAction extends AbstractApiAction {

    private final PasswordHasher passwordHasher;

    @Override
    protected void consumeParameters(final RestRequest request) {
        super.consumeParameters(request);
        request.param("filterBy");
    }

    public static final List<String> RESTRICTED_FROM_USERNAME = ImmutableList.of(
        ":" // Not allowed in basic auth, see https://stackoverflow.com/a/33391003/533057
    );

    private static final List<Route> routes = addRoutesPrefix(
        ImmutableList.of(
            new Route(Method.GET, "/user/{name}"),
            new Route(Method.GET, "/user"),
            new Route(Method.DELETE, "/user/{name}"),
            new Route(Method.PUT, "/user/{name}"),

            // corrected mapping, introduced in OpenSearch Security
            new Route(Method.GET, "/internalusers/{name}"),
            new Route(Method.GET, "/internalusers"),
            new Route(Method.DELETE, "/internalusers/{name}"),
            new Route(Method.PUT, "/internalusers/{name}"),
            new Route(Method.PATCH, "/internalusers"),
            new Route(Method.PATCH, "/internalusers/{name}")
        )
    );

    private static final List<DeprecatedRoute> deprecatedRoutes = addLegacyRoutesPrefix(
        ImmutableList.of(
            new DeprecatedRoute(Method.GET, "/user/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.GET, "/user", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.DELETE, "/user/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PUT, "/user/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),

            // corrected mapping, introduced in OpenSearch Security
            new DeprecatedRoute(Method.GET, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.GET, "/internalusers", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.DELETE, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PUT, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PATCH, "/internalusers", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PATCH, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE)
        )
    );

    UserService userService;

    @Inject
    public InternalUsersApiAction(
        final ClusterService clusterService,
        final ThreadPool threadPool,
        final UserService userService,
        final SecurityApiDependencies securityApiDependencies,
        final PasswordHasher passwordHasher
    ) {
        super(Endpoint.INTERNALUSERS, clusterService, threadPool, securityApiDependencies);
        this.userService = userService;
        this.requestHandlersBuilder.configureRequestHandlers(this::internalUsersApiRequestHandlers);
        this.passwordHasher = passwordHasher;
    }

    @Override
    public List<Route> routes() {
        return routes;
    }

    @Override
    public List<DeprecatedRoute> deprecatedRoutes() {
        return deprecatedRoutes;
    }

    @Override
    protected CType<?> getConfigType() {
        return CType.INTERNALUSERS;
    }

    @Override
    protected boolean supportsAsync() {
        return true;
    }

    private void internalUsersApiRequestHandlers(RequestHandler.RequestHandlersBuilder requestHandlersBuilder) {
        requestHandlersBuilder.onGetRequest(
            request -> ValidationResult.success(request).map(this::processGetRequest).map(securityConfiguration -> {
                final var configuration = securityConfiguration.configuration();
                filterUsers(configuration, filterParam(request));
                return ValidationResult.success(securityConfiguration);
            })
        )
            .onChangeRequest(Method.PATCH, this::processPatchRequest)
            .onChangeRequest(
                Method.PUT,
                request -> endpointValidator.withRequiredEntityName(nameParam(request))
                    .map(username -> loadConfigurationWithEntityContent(username, request))
                    .map(endpointValidator::isAllowedToChangeImmutableEntity)
                    .map(this::validateSecurityRoles)
                    .map(securityConfiguration -> createOrUpdateAccount(request, securityConfiguration))
                    .map(this::validateAndUpdatePassword)
                    .map(this::addEntityToConfig)
            )
            .withPaginatedGetRequest(this::routeGetRequest);

    }

    @Override
    protected void postLoadForPagination(final RestRequest request, final SecurityDynamicConfiguration<?> configuration) {
        userService.includeAccountsIfType(configuration, filterParam(request));
    }

    protected final ValidationResult<SecurityConfiguration> filterUsers(SecurityDynamicConfiguration<?> users, UserFilterType userType) {
        userService.includeAccountsIfType(users, userType);
        return ValidationResult.success(SecurityConfiguration.of(users.getCType().toString(), users));

    }

    protected final UserFilterType filterParam(final RestRequest request) {
        final String filter = request.param("filterBy");
        if (Strings.isNullOrEmpty(filter)) {
            return UserFilterType.ANY;
        }
        return UserFilterType.fromString(filter);
    }

    ValidationResult<SecurityConfiguration> validateSecurityRoles(final SecurityConfiguration securityConfiguration) throws IOException {
        // check here that all roles are not hidden and all mappings are mutable (not static, reserved or hidden)
        return loadConfiguration(CType.ROLES, false, false).map(
            rolesConfiguration -> loadConfiguration(CType.ROLESMAPPING, false, false).map(roleMappingsConfiguration -> {
                final var contentAsNode = (ObjectNode) securityConfiguration.requestContent();
                final var securityJsonNode = new SecurityJsonNode(contentAsNode);
                var securityRoles = securityJsonNode.get("opendistro_security_roles").asList();
                securityRoles = securityRoles == null ? List.of() : securityRoles;
                final var rolesValid = endpointValidator.validateRoles(securityRoles, rolesConfiguration);
                if (!rolesValid.isValid()) {
                    return ValidationResult.error(rolesValid.status(), rolesValid.errorMessage());
                }
                for (final var role : securityRoles) {
                    final var roleMappingValid = endpointValidator.isAllowedToChangeImmutableEntity(
                        SecurityConfiguration.of(role, roleMappingsConfiguration)
                    );
                    if (!roleMappingValid.isValid()) {
                        return ValidationResult.error(roleMappingValid.status(), roleMappingValid.errorMessage());
                    }
                }
                return ValidationResult.success(securityConfiguration);
            })
        );
    }

    ValidationResult<SecurityConfiguration> createOrUpdateAccount(
        final RestRequest request,
        final SecurityConfiguration securityConfiguration
    ) throws IOException {
        try {
            final var username = securityConfiguration.entityName();
            final var content = (ObjectNode) securityConfiguration.requestContent();
            if (request.hasParam("attributes")) {
                content.put("attributes", request.param("attributes"));
            }
            if (request.hasParam("enabled")) {
                content.put("enabled", request.param("enabled"));
            }
            content.put("name", username);
            final var existingUser = existingUser(securityConfiguration);
            // FIXME add better solution for account and internal users
            final var updateConfiguration = userService.createOrUpdateAccount(content);
            // the hash is final at this point, so a password change can be detected
            stampTimestamps(content, existingUser, now());
            // remove extra user in case we deal with the new one. not nice better to redesign account users.
            if (!securityConfiguration.entityExists()) updateConfiguration.remove(securityConfiguration.entityName());
            return ValidationResult.success(SecurityConfiguration.of(content, username, updateConfiguration));
        } catch (UserServiceException ex) {
            return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage(ex.getMessage()));
        }
    }

    /** The current time in the format set by {@link SecuritySettings#RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT}. */
    private String now() {
        return clusterService.getClusterSettings().get(SecuritySettings.RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT).format(Instant.now());
    }

    private static InternalUserV7 existingUser(final SecurityConfiguration securityConfiguration) {
        if (securityConfiguration.entityExists()
            && securityConfiguration.configuration().getCEntry(securityConfiguration.entityName()) instanceof InternalUserV7 user) {
            return user;
        }
        return null;
    }

    /**
     * Sets the system managed attributes {@code _system.created_at} and {@code _system.password_changed_at}. Client supplied
     * system attributes are discarded. The creation time is kept from the existing user and the password change time is only
     * refreshed when the hash differs from the existing one. Users created before these attributes existed keep them unset until
     * their password changes. Expects the final hash to be present in the content.
     *
     * <p>A service account gets a new random password on every write and nobody ever sees it, so its hash always differs. For
     * these accounts the password change time is set when the account is created and kept after that, it is not a record of
     * the last update.
     */
    static void stampTimestamps(final ObjectNode content, final InternalUserV7 existing, final String now) {
        final ObjectNode attributes = content.get("attributes") instanceof ObjectNode node ? node : content.putObject("attributes");
        final var clientSupplied = attributes.properties()
            .stream()
            .map(Map.Entry::getKey)
            .filter(name -> name.startsWith(InternalUserV7.SYSTEM_ATTRIBUTE_PREFIX))
            .toList();
        clientSupplied.forEach(attributes::remove);

        if (existing == null) {
            attributes.put(InternalUserV7.CREATED_AT_ATTRIBUTE, now);
            attributes.put(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE, now);
            return;
        }
        final var createdAt = existing.systemAttribute(InternalUserV7.CREATED_AT_ATTRIBUTE);
        if (createdAt != null) {
            attributes.put(InternalUserV7.CREATED_AT_ATTRIBUTE, createdAt);
        }
        final var newHash = content.has("hash") ? content.get("hash").asText() : null;
        final var passwordChangedAt = existing.systemAttribute(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE);
        if (!isServiceAccount(attributes) && !Objects.equals(newHash, existing.getHash())) {
            attributes.put(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE, now);
        } else if (passwordChangedAt != null) {
            attributes.put(InternalUserV7.PASSWORD_CHANGED_AT_ATTRIBUTE, passwordChangedAt);
        }
    }

    private static boolean isServiceAccount(final ObjectNode attributes) {
        return attributes.has("service") && "true".equalsIgnoreCase(attributes.get("service").asText());
    }

    ValidationResult<SecurityConfiguration> validateAndUpdatePassword(final SecurityConfiguration securityConfiguration) {
        // when updating an existing user password hash can be blank, which means no changes
        // for existing users, hash is optional
        final var username = securityConfiguration.entityName();
        final var contentAsNode = (ObjectNode) securityConfiguration.requestContent();
        final var securityJsonNode = new SecurityJsonNode(contentAsNode);
        if (securityConfiguration.entityExists() && securityJsonNode.get("hash").asString() == null) {
            final String hash = ((Hashed) securityConfiguration.configuration().getCEntry(username)).getHash();
            if (Strings.isNullOrEmpty(hash)) {
                return ValidationResult.error(
                    RestStatus.INTERNAL_SERVER_ERROR,
                    payload(
                        RestStatus.INTERNAL_SERVER_ERROR,
                        "Existing user " + username + " has no password, and no new password or hash was specified."
                    )
                );
            }
            contentAsNode.put("hash", hash);
        }
        return ValidationResult.success(securityConfiguration);
    }

    @Override
    protected EndpointValidator createEndpointValidator() {
        return new EndpointValidator() {
            @Override
            public Endpoint endpoint() {
                return endpoint;
            }

            @Override
            public RestApiAuthorizationEvaluator restApiAuthorizationEvaluator() {
                return securityApiDependencies.restApiAuthorizationEvaluator();
            }

            @Override
            public ValidationResult<SecurityConfiguration> onConfigChange(SecurityConfiguration securityConfiguration) throws IOException {
                // this method will be called only for PATCH
                return EndpointValidator.super.onConfigChange(securityConfiguration).map(this::validateUserName)
                    .map(this::generateHashForPassword)
                    .map(InternalUsersApiAction.this::validateAndUpdatePassword)
                    .map(sc -> {
                        stampTimestamps((ObjectNode) sc.requestContent(), existingUser(sc), now());
                        return ValidationResult.success(sc);
                    })
                    .map(InternalUsersApiAction.this::validateSecurityRoles);
            }

            private ValidationResult<SecurityConfiguration> validateUserName(final SecurityConfiguration securityConfiguration) {
                return UserService.restrictedFromUsername(securityConfiguration.entityName())
                    .<ValidationResult<SecurityConfiguration>>map(m -> ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage(m)))
                    .orElseGet(() -> ValidationResult.success(securityConfiguration));
            }

            private ValidationResult<SecurityConfiguration> generateHashForPassword(final SecurityConfiguration securityConfiguration) {
                final var content = (ObjectNode) securityConfiguration.requestContent();
                if (content.has("password")) {
                    final var plainTextPassword = content.get("password").asText();
                    content.remove("password");
                    content.put("hash", passwordHasher.hash(plainTextPassword.toCharArray()));
                }
                return ValidationResult.success(securityConfiguration);
            }

            @Override
            public RequestContentValidator createRequestContentValidator(Object... params) {
                return RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
                    @Override
                    public Object[] params() {
                        return params;
                    }

                    @Override
                    public Settings settings() {
                        return securityApiDependencies.settings();
                    }

                    @Override
                    public Map<String, RequestContentValidator.FieldConfiguration> allowedKeys() {
                        final ImmutableMap.Builder<String, FieldConfiguration> allowedKeys = ImmutableMap.builder();
                        if (isCurrentUserAdmin()) {
                            allowedKeys.put("hidden", FieldConfiguration.of(DataType.BOOLEAN));
                            allowedKeys.put("reserved", FieldConfiguration.of(DataType.BOOLEAN));
                        }
                        return allowedKeys.put("backend_roles", FieldConfiguration.of(DataType.ARRAY))
                            .put("attributes", FieldConfiguration.of(DataType.OBJECT))
                            .put("description", FieldConfiguration.of(DataType.STRING))
                            .put("opendistro_security_roles", FieldConfiguration.of(DataType.ARRAY))
                            .put("hash", FieldConfiguration.of(DataType.STRING))
                            .put("password", FieldConfiguration.of(DataType.STRING))
                            .build();
                    }
                });
            }
        };
    }

}
