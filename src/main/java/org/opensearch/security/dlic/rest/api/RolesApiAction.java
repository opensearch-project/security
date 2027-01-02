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
import java.util.Map;
import java.util.Objects;
import java.util.stream.StreamSupport;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import org.apache.commons.lang3.tuple.Pair;

import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.security.configuration.Salt;
import org.opensearch.security.dlic.rest.validation.EndpointValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.DataType;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.FieldConfiguration;
import org.opensearch.security.dlic.rest.validation.RolePermissionValidator;
import org.opensearch.security.dlic.rest.validation.ValidationResult;
import org.opensearch.security.privileges.UserAttributes;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.threadpool.ThreadPool;

import tools.jackson.core.JsonPointer;
import tools.jackson.databind.JsonNode;

import static org.opensearch.security.dlic.rest.api.RequestHandler.methodNotImplementedHandler;
import static org.opensearch.security.dlic.rest.support.Utils.OPENDISTRO_API_DEPRECATION_MESSAGE;
import static org.opensearch.security.dlic.rest.support.Utils.addLegacyRoutesPrefix;
import static org.opensearch.security.dlic.rest.support.Utils.addRoutesPrefix;

public class RolesApiAction extends AbstractApiAction {

    private final RolePermissionValidator permissionValidator;

    private static final List<Route> routes = addRoutesPrefix(
        ImmutableList.of(
            new Route(Method.GET, "/roles"),
            new Route(Method.GET, "/roles/{name}"),
            new Route(Method.DELETE, "/roles/{name}"),
            new Route(Method.PUT, "/roles"),
            new Route(Method.PUT, "/roles/{name}"),
            new Route(Method.PATCH, "/roles"),
            new Route(Method.PATCH, "/roles/{name}")
        )
    );

    private static final List<DeprecatedRoute> deprecatedRoutes = addLegacyRoutesPrefix(
        ImmutableList.of(
            new DeprecatedRoute(Method.GET, "/roles", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.GET, "/roles/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.DELETE, "/roles/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PUT, "/roles", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PUT, "/roles/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PATCH, "/roles", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PATCH, "/roles/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE)
        )
    );

    public static class RoleRequestContentValidator extends RequestContentValidator {

        private static final Salt SALT = new Salt(new byte[] { 1, 2, 3, 4, 5, 1, 2, 3, 4, 5, 1, 2, 3, 4, 5, 6 });

        protected RoleRequestContentValidator(ValidationContext validationContext) {
            super(validationContext);
        }

        @Override
        public ValidationResult<JsonNode> validate(RestRequest request, JsonNode jsonContent) throws IOException {
            return super.validate(request, jsonContent).map(this::validateMaskedFields)
                .map(content -> validateIndexPermissions(request, content));
        }

        @Override
        public ValidationResult<JsonNode> validate(RestRequest request, JsonNode patchedContent, JsonNode originalContent)
            throws IOException {
            return super.validate(request, patchedContent, originalContent).map(this::validateMaskedFields)
                .map(content -> validateIndexPermissions(request, content));
        }

        private ValidationResult<JsonNode> validateIndexPermissions(RestRequest request, JsonNode content) {
            int index = 0;
            for (JsonNode permission : content.path("index_permissions")) {
                JsonNode dls = permission.path("dls");
                if (!dls.isMissingNode() && !dls.isNull()) {
                    String error = null;
                    if (!dls.isTextual()) {
                        error = "DLS must be a query DSL object encoded as a string";
                    } else if (!dls.asText().isEmpty() && !UserAttributes.needsAttributeSubstitution(dls.asText())) {
                        // User-dependent templates are parsed after substitution during authorization.
                        try {
                            DocumentPrivileges.getRenderedDlsQuery(request.getXContentRegistry(), dls.asText());
                        } catch (Exception e) {
                            error = "DLS must contain exactly one valid query DSL object";
                        }
                    }
                    if (error != null) {
                        validationError = ValidationError.WRONG_DATATYPE;
                        wrongDataTypes.put("index_permissions[" + index + "].dls", error);
                    }
                }
                JsonNode restrictToAlias = permission.path("restrict_to_alias");
                if (!restrictToAlias.isMissingNode() && !restrictToAlias.isNull() && !restrictToAlias.isBoolean()) {
                    validationError = ValidationError.WRONG_DATATYPE;
                    wrongDataTypes.put("index_permissions[" + index + "].restrict_to_alias", "Boolean expected");
                }
                index++;
            }
            return validationError == ValidationError.NONE
                ? ValidationResult.success(content)
                : ValidationResult.error(RestStatus.BAD_REQUEST, this);
        }

        private ValidationResult<JsonNode> validateMaskedFields(final JsonNode content) {
            StreamSupport.stream(content.withArray(JsonPointer.compile("/index_permissions")).spliterator(), false)
                .flatMap(
                    indexPermissionsNode -> StreamSupport.stream(indexPermissionsNode.withArray("/masked_fields").spliterator(), false)
                )
                .map(this::validateMaskedFieldSyntax)
                .filter(Objects::nonNull)
                .forEach(wrongMaskedField -> {
                    this.validationError = ValidationError.WRONG_DATATYPE;
                    wrongDataTypes.put("Masked field not valid: " + wrongMaskedField.getLeft(), wrongMaskedField.getRight());
                });
            if (validationError != ValidationError.NONE) {
                return ValidationResult.error(RestStatus.BAD_REQUEST, this);
            }
            return ValidationResult.success(content);
        }

        private Pair<String, String> validateMaskedFieldSyntax(final JsonNode maskedFieldNode) {
            try {
                new FieldMasking.FieldMaskingExpression(maskedFieldNode.asText());
            } catch (Exception e) {
                return Pair.of(maskedFieldNode.asText(), e.getMessage());
            }
            return null;
        }

    }

    @Inject
    public RolesApiAction(
        final ClusterService clusterService,
        final ThreadPool threadPool,
        final SecurityApiDependencies securityApiDependencies,
        final RolePermissionValidator permissionValidator
    ) {
        super(Endpoint.ROLES, clusterService, threadPool, securityApiDependencies);
        this.permissionValidator = permissionValidator;
        this.requestHandlersBuilder.configureRequestHandlers(this::rolesApiRequestHandlers);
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
        return CType.ROLES;
    }

    @Override
    protected boolean supportsAsync() {
        // Enabled per issue #6337: role writes fan out to every node and are exactly the shape
        // (index write + cluster reload) that benefits from the task framework.
        return true;
    }

    private void rolesApiRequestHandlers(RequestHandler.RequestHandlersBuilder requestHandlersBuilder) {
        requestHandlersBuilder.onChangeRequest(Method.PATCH, this::processPatchRequest).override(Method.POST, methodNotImplementedHandler);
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
            public ValidationResult<SecurityConfiguration> isAllowedToChangeImmutableEntity(SecurityConfiguration securityConfiguration)
                throws IOException {
                return EndpointValidator.super.isAllowedToChangeImmutableEntity(securityConfiguration).map(
                    ignore -> isAllowedToChangeEntityWithRestAdminPermissions(securityConfiguration)
                );
            }

            @Override
            public RequestContentValidator createRequestContentValidator(Object... params) {
                return new RoleRequestContentValidator(new RequestContentValidator.ValidationContext() {
                    @Override
                    public Object[] params() {
                        return params;
                    }

                    @Override
                    public Settings settings() {
                        return securityApiDependencies.settings();
                    }

                    @Override
                    public Map<String, FieldConfiguration> allowedKeys() {
                        final ImmutableMap.Builder<String, FieldConfiguration> allowedKeys = ImmutableMap.builder();
                        if (isCurrentUserAdmin()) {
                            allowedKeys.put("hidden", FieldConfiguration.of(DataType.BOOLEAN));
                            allowedKeys.put("reserved", FieldConfiguration.of(DataType.BOOLEAN));
                        }
                        return allowedKeys.put("cluster_permissions", FieldConfiguration.of(DataType.ARRAY))
                            .put("tenant_permissions", FieldConfiguration.of(DataType.ARRAY))
                            .put("index_permissions", FieldConfiguration.of(DataType.ARRAY))
                            .put("description", FieldConfiguration.of(DataType.STRING))
                            .build();
                    }
                }) {
                    @Override
                    public ValidationResult<JsonNode> validate(RestRequest request, JsonNode content) throws IOException {
                        return super.validate(request, content).map(this::validatePermissions);
                    }

                    private ValidationResult<JsonNode> validatePermissions(JsonNode content) {
                        var groups = securityApiDependencies.configurationRepository()
                            .getConfiguration(CType.ACTIONGROUPS)
                            .withStaticConfig()
                            .getCEntries()
                            .keySet();
                        return permissionValidator.validate(content, groups);
                    }

                    @Override
                    public ValidationResult<JsonNode> validate(RestRequest request, JsonNode content, JsonNode original)
                        throws IOException {
                        return super.validate(request, content, original).map(this::validatePermissions);
                    }
                };
            }
        };
    }

}
