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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.google.common.collect.ImmutableSet;
import org.apache.commons.lang3.tuple.Pair;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchException;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.support.WriteRequest.RefreshPolicy;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.CheckedSupplier;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.util.concurrent.ThreadContext.StoredContext;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.Strings;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentHelper;
import org.opensearch.index.engine.VersionConflictEngineException;
import org.opensearch.rest.BaseRestHandler;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.rest.RestRequestFilter;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.action.configupdate.ConfigUpdateAction;
import org.opensearch.security.action.configupdate.ConfigUpdateRequest;
import org.opensearch.security.action.configupdate.ConfigUpdateResponse;
import org.opensearch.security.action.configupdate.SecurityConfigWriteAction;
import org.opensearch.security.action.configupdate.SecurityConfigWriteRequest;
import org.opensearch.security.dlic.rest.api.pagination.PaginationCursor;
import org.opensearch.security.dlic.rest.api.pagination.PaginationParams;
import org.opensearch.security.dlic.rest.api.pagination.PaginationRequestParser;
import org.opensearch.security.dlic.rest.api.pagination.PaginationResult;
import org.opensearch.security.dlic.rest.api.pagination.Paginator;
import org.opensearch.security.dlic.rest.support.Utils;
import org.opensearch.security.dlic.rest.validation.EndpointValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.dlic.rest.validation.SecurityApiRequestValidator;
import org.opensearch.security.dlic.rest.validation.ValidationResult;
import org.opensearch.security.filter.SecurityRequestFactory;
import org.opensearch.security.securityconf.DynamicConfigFactory;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.node.NodeClient;

import com.flipkart.zjsonpatch.Jackson3JsonDiff;
import com.flipkart.zjsonpatch.Jackson3JsonPatch;
import com.flipkart.zjsonpatch.JsonPatchApplicationException;
import tools.jackson.core.JsonPointer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import static org.opensearch.security.dlic.rest.api.RequestHandler.methodNotImplementedHandler;
import static org.opensearch.security.dlic.rest.api.Responses.badRequestMessage;
import static org.opensearch.security.dlic.rest.api.Responses.conflict;
import static org.opensearch.security.dlic.rest.api.Responses.forbidden;
import static org.opensearch.security.dlic.rest.api.Responses.forbiddenMessage;
import static org.opensearch.security.dlic.rest.api.Responses.internalServerError;
import static org.opensearch.security.dlic.rest.api.Responses.payload;
import static org.opensearch.security.dlic.rest.support.Utils.withIOException;

public abstract class AbstractApiAction extends BaseRestHandler implements RestRequestFilter {

    private final static Logger LOGGER = LogManager.getLogger(AbstractApiAction.class);

    private final static Set<String> supportedPatchOperations = Set.of("add", "replace", "remove");

    private final static String supportedPatchOperationsAsString = String.join(",", supportedPatchOperations);

    protected final ClusterService clusterService;

    protected final ThreadPool threadPool;

    private Map<Method, RequestHandler> requestHandlers;

    protected final RequestHandler.RequestHandlersBuilder requestHandlersBuilder;

    protected final EndpointValidator endpointValidator;

    protected final Endpoint endpoint;

    protected final SecurityApiDependencies securityApiDependencies;

    protected AbstractApiAction(
        final Endpoint endpoint,
        final ClusterService clusterService,
        final ThreadPool threadPool,
        final SecurityApiDependencies securityApiDependencies
    ) {
        super();
        this.endpoint = endpoint;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
        this.securityApiDependencies = securityApiDependencies;
        this.requestHandlersBuilder = new RequestHandler.RequestHandlersBuilder();
        this.requestHandlersBuilder.configureRequestHandlers(this::buildDefaultRequestHandlers);
        this.endpointValidator = createEndpointValidator();
    }

    private void buildDefaultRequestHandlers(final RequestHandler.RequestHandlersBuilder builder) {
        builder.withAccessHandler(request -> securityApiDependencies.restApiAuthorizationEvaluator().isCurrentUserAdminFor(endpoint))
            .withSaveOrUpdateConfigurationHandler(this::saveOrUpdateConfiguration)
            .withAsyncTaskSubmitter(this::maybeSubmitAsTask)
            .add(Method.POST, methodNotImplementedHandler)
            .add(Method.PATCH, methodNotImplementedHandler)
            .onGetRequest(this::processGetRequest)
            .withPaginatedGetRequest(this::routeGetRequest)
            .onChangeRequest(Method.DELETE, this::processDeleteRequest)
            .onChangeRequest(Method.PUT, this::processPutRequest);
    }

    /**
     * Endpoint-level opt-in for the {@code wait_for_completion} query parameter and the OpenSearch
     * task framework. When {@code false} (the default), every change request is handled fully
     * synchronously and {@code wait_for_completion} is ignored, exactly matching the pre-existing
     * behavior. Subclasses that override this to {@code true} allow callers to pass
     * {@code wait_for_completion=false}, in which case the update is submitted as a Task and
     * {@code {"task":"nodeId:taskId"}} is returned immediately.
     */
    protected boolean supportsAsync() {
        return false;
    }

    /**
     * Pre-branch invoked from {@link RequestHandler.RequestHandlersBuilder#onChangeRequest} before
     * the sync save path. Returns {@code true} only when the endpoint has opted in via
     * {@link #supportsAsync()} <b>and</b> the caller passed {@code wait_for_completion=false} — the
     * update is then dispatched through the task framework, a task-id response is written to the
     * channel, and the caller is expected to skip the sync path.
     *
     * <p>Any other combination returns {@code false}, so the existing sync path handles the request
     * unchanged.
     */
    private boolean maybeSubmitAsTask(
        final RestChannel channel,
        final RestRequest request,
        final Client client,
        final SecurityDynamicConfiguration<?> configuration,
        final String entityName,
        final String successMessage,
        final RestStatus successStatus
    ) {
        if (!supportsAsync()) {
            return false;
        }
        if (request.paramAsBoolean("wait_for_completion", true)) {
            return false;
        }
        if (!(client instanceof NodeClient)) {
            // Defensive: this handler always runs off a NodeClient today, so this branch is
            // effectively unreachable — but avoid a runtime ClassCastException if that ever
            // changes and gracefully fall back to sync execution.
            LOGGER.debug("Client is not a NodeClient; cannot submit as task, falling back to sync path");
            return false;
        }
        final NodeClient nodeClient = (NodeClient) client;
        final CType<?> cType = getConfigType();

        // Build the IndexRequest using the same helper the sync path uses, so async and sync
        // writes stay byte-identical. Includes seqNo/primaryTerm preconditions for optimistic
        // concurrency and the correct refresh policy for security-index writes.
        final IndexRequest indexRequest = createIndexRequestForConfig(securityApiDependencies, cType, configuration);

        final String description = entityName == null ? cType.toLCString() : cType.toLCString() + "/" + entityName;
        final SecurityConfigWriteRequest updateRequest = new SecurityConfigWriteRequest(
            indexRequest,
            cType.toLCString(),
            description,
            successMessage,
            successStatus
        );

        // Persist the eventual task result in .tasks so callers can retrieve it via
        // GET /_tasks/{task_id} after completion. The request itself always signals this via
        // getShouldStoreResult() — see SecurityConfigWriteRequest.
        final org.opensearch.tasks.Task task = nodeClient.executeLocally(
            SecurityConfigWriteAction.INSTANCE,
            updateRequest,
            org.opensearch.tasks.LoggingTaskListener.instance()
        );

        try (final XContentBuilder builder = channel.newBuilder()) {
            builder.startObject();
            builder.field("task", nodeClient.getLocalNodeId() + ":" + task.getId());
            builder.endObject();
            channel.sendResponse(new BytesRestResponse(RestStatus.OK, builder));
        } catch (final IOException e) {
            throw ExceptionsHelper.convertToOpenSearchException(e);
        }
        return true;
    }

    /**
     * Routes a GET to the paginated path when pagination parameters are present,
     * or falls back to the legacy handler.
     *
     */
    protected ValidationResult<ToXContent> routeGetRequest(final RestRequest request) throws IOException {
        if (PaginationRequestParser.isPaginationRequested(request)) {
            return processPaginatedGetRequest(request);
        }
        return null;
    }

    protected final ValidationResult<SecurityConfiguration> processDeleteRequest(final RestRequest request) throws IOException {
        return endpointValidator.withRequiredEntityName(nameParam(request))
            .map(entityName -> loadConfiguration(entityName, false))
            .map(endpointValidator::onConfigDelete)
            .map(this::removeEntityFromConfig);
    }

    protected final ValidationResult<SecurityConfiguration> removeEntityFromConfig(final SecurityConfiguration securityConfiguration) {
        final var configuration = securityConfiguration.configuration();
        configuration.remove(securityConfiguration.entityName());
        return ValidationResult.success(securityConfiguration);
    }

    protected final ValidationResult<SecurityConfiguration> processGetRequest(final RestRequest request) throws IOException {
        return loadConfiguration(getConfigType(), true, true).map(
            configuration -> ValidationResult.success(SecurityConfiguration.of(nameParam(request), configuration))
        ).map(endpointValidator::onConfigLoad).map(securityConfiguration -> securityConfiguration.maybeEntityName().map(entityName -> {
            securityConfiguration.configuration().removeOthers(entityName);
            return ValidationResult.success(securityConfiguration);
        }).orElse(ValidationResult.success(securityConfiguration)));
    }

    /**
     * Handles a collection GET with pagination parameters.
     */
    protected ValidationResult<ToXContent> processPaginatedGetRequest(final RestRequest request) throws IOException {
        return PaginationRequestParser.parse(request).map(params -> {
            if (nameParam(request) != null) {
                return ValidationResult.error(
                    RestStatus.BAD_REQUEST,
                    badRequestMessage("Pagination parameters are not supported for single-entity GET requests.")
                );
            }
            return loadConfiguration(getConfigType(), true, true).map(
                configuration -> ValidationResult.success(SecurityConfiguration.of(null, configuration))
            ).map(endpointValidator::onConfigLoad).map(securityConfiguration -> {
                final SecurityDynamicConfiguration<?> configuration = securityConfiguration.configuration();
                postLoadForPagination(request, configuration);
                if (params.hasCursor()) {
                    return PaginationCursor.decode(params.nextToken, getConfigType(), params.sort)
                        .map(cursor -> buildPaginatedPage(configuration, params, cursor));
                }
                return buildPaginatedPage(configuration, params, null);
            });
        });
    }

    /**
     * Hook for subclasses to apply endpoint-specific post-load transformations
     * (e.g. filtering or augmentation) to the configuration before it is paginated.
     * The default implementation is a no-op.
     *
     * @param request       the incoming REST request (carries query params like {@code filterBy}, {@code show_all})
     * @param configuration the fully loaded and redacted configuration to mutate in place
     */
    protected void postLoadForPagination(final RestRequest request, final SecurityDynamicConfiguration<?> configuration) {}

    /**
     * Builds a single page from the fully-loaded configuration.
     *
     * @param configuration fully loaded and redacted configuration
     * @param params        validated pagination parameters
     * @param cursor        pre-validated cursor from a prior page
     * @return a {@link ValidationResult}
     */
    @SuppressWarnings("unchecked")
    protected <T> ValidationResult<ToXContent> buildPaginatedPage(
        final SecurityDynamicConfiguration<?> configuration,
        final PaginationParams params,
        final PaginationCursor cursor
    ) {
        final PaginationResult<T> page = Paginator.paginate((Map<String, T>) configuration.getCEntries(), params, cursor, getConfigType());
        return ValidationResult.success(page);
    }

    /**
     * Process patch requests for all types of configuration, which can be one entity in the URI or a list of entities in the request body.
     **/
    protected final ValidationResult<SecurityConfiguration> processPatchRequest(final RestRequest request) throws IOException {
        return loadConfiguration(nameParam(request), false).map(
            securityConfiguration -> withPatchRequestContent(request).map(
                patchContent -> securityConfiguration.maybeEntityName()
                    .map(entityName -> patchEntity(request, patchContent, securityConfiguration))
                    .orElseGet(() -> patchEntities(request, patchContent, securityConfiguration))
            )
        );
    }

    protected final ValidationResult<JsonNode> withPatchRequestContent(final RestRequest request) {
        try {
            final var parsedPatchRequestContent = Utils.toJsonNode(request.content().utf8ToString());
            if (!(parsedPatchRequestContent instanceof ArrayNode)) {
                return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage("Wrong request body"));
            }
            final var operations = patchOperations(parsedPatchRequestContent);
            if (operations.isEmpty()) {
                return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage("Wrong request body"));
            }
            for (final var patchOperation : operations) {
                if (!supportedPatchOperations.contains(patchOperation)) {
                    return ValidationResult.error(
                        RestStatus.BAD_REQUEST,
                        badRequestMessage(
                            "Unsupported patch operation: " + patchOperation + ". Supported are: " + supportedPatchOperationsAsString
                        )
                    );
                }
            }
            return ValidationResult.success(parsedPatchRequestContent);
        } catch (final IOException e) {
            LOGGER.debug("Error while parsing JSON patch", e);
            return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage("Error in JSON patch: " + e.getMessage()));
        }
    }

    protected final ValidationResult<SecurityConfiguration> patchEntity(
        final RestRequest request,
        final JsonNode patchContent,
        final SecurityConfiguration securityConfiguration
    ) {
        final var entityName = securityConfiguration.entityName();
        final var configuration = securityConfiguration.configuration();
        return withIOException(
            () -> endpointValidator.isAllowedToChangeImmutableEntity(securityConfiguration)
                .map(endpointValidator::entityExists)
                .map(ignore -> {
                    final var configurationAsJson = (ObjectNode) Utils.convertJsonToJackson(configuration, true);
                    final var entityAsJson = (ObjectNode) configurationAsJson.get(entityName);
                    return withJsonPatchException(
                        () -> endpointValidator.createRequestContentValidator(entityName)
                            .validate(request, Jackson3JsonPatch.apply(patchContent, entityAsJson), configurationAsJson.get(entityName))
                            .map(
                                patchedEntity -> endpointValidator.onConfigChange(
                                    SecurityConfiguration.of(patchedEntity, entityName, configuration)
                                ).map(sc -> ValidationResult.success(patchedEntity))
                            )
                            .map(patchedEntity -> {
                                final var updatedConfigurationAsJson = configurationAsJson.deepCopy().set(entityName, patchedEntity);
                                return ValidationResult.success(
                                    SecurityConfiguration.of(
                                        entityName,
                                        SecurityDynamicConfiguration.fromNode(
                                            updatedConfigurationAsJson,
                                            configuration.getCType(),
                                            configuration.getVersion(),
                                            configuration.getSeqNo(),
                                            configuration.getPrimaryTerm()
                                        )
                                    )
                                );
                            })
                    );
                })
        );
    }

    protected ValidationResult<SecurityConfiguration> patchEntities(
        final RestRequest request,
        final JsonNode patchContent,
        final SecurityConfiguration securityConfiguration
    ) {
        final var configuration = securityConfiguration.configuration();
        final var configurationAsJson = (ObjectNode) Utils.convertJsonToJackson(configuration, true);
        return withIOException(() -> withJsonPatchException(() -> {
            final var patchedConfigurationAsJson = Jackson3JsonPatch.apply(patchContent, configurationAsJson);
            JsonNode patch = Jackson3JsonDiff.asJson(configurationAsJson, patchedConfigurationAsJson);
            if (patch.isEmpty()) {
                return ValidationResult.error(RestStatus.OK, payload(RestStatus.OK, "No updates required"));
            }
            for (final var entityName : patchEntityNames(patchContent)) {
                final var beforePatchEntity = configurationAsJson.get(entityName);
                final var patchedEntity = patchedConfigurationAsJson.get(entityName);
                // verify we can process existing or updated entities
                if (beforePatchEntity != null && !Objects.equals(beforePatchEntity, patchedEntity)) {
                    final var checkEntityCanBeProcess = endpointValidator.isAllowedToChangeImmutableEntity(
                        SecurityConfiguration.of(entityName, configuration)
                    );
                    if (!checkEntityCanBeProcess.isValid()) {
                        return checkEntityCanBeProcess;
                    }
                }
                // entity removed no need to process patched content
                if (patchedEntity == null) {
                    continue;
                }
                // create or update case of the entity. we need to verify new JSON configuration for them
                if ((beforePatchEntity == null) || !Objects.equals(beforePatchEntity, patchedEntity)) {
                    final var validator = endpointValidator.createRequestContentValidator(entityName);
                    if (beforePatchEntity != null) {
                        validator.withOriginalContent(beforePatchEntity);
                    }
                    final var requestCheck = validator.validate(request, patchedEntity);
                    if (!requestCheck.isValid()) {
                        return ValidationResult.error(requestCheck.status(), requestCheck.errorMessage());
                    }
                }
                // verify new JSON content for each entity using same set of validator we use for PUT, PATCH and DELETE
                final var additionalValidatorCheck = endpointValidator.onConfigChange(
                    SecurityConfiguration.of(patchedEntity, entityName, configuration)
                );
                if (!additionalValidatorCheck.isValid()) {
                    return additionalValidatorCheck;
                }
            }
            return ValidationResult.success(
                SecurityConfiguration.of(
                    null,// there is no entity name in case of patch, since there could be more the one diff entity within configuration
                    SecurityDynamicConfiguration.fromNode(
                        patchedConfigurationAsJson,
                        configuration.getCType(),
                        configuration.getVersion(),
                        configuration.getSeqNo(),
                        configuration.getPrimaryTerm()
                    )
                )
            );
        }));
    }

    private ValidationResult<SecurityConfiguration> withJsonPatchException(
        final CheckedSupplier<ValidationResult<SecurityConfiguration>, IOException> action
    ) throws IOException {
        try {
            return action.get();
        } catch (final JsonPatchApplicationException e) {
            LOGGER.debug("Error while applying JSON patch", e);
            return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage(e.getMessage()));
        }
    }

    protected final Set<String> patchOperations(final JsonNode patchRequestContent) {
        final var operations = ImmutableSet.<String>builder();
        for (final JsonNode node : patchRequestContent) {
            if (node.has("op")) operations.add(node.get("op").asText());
        }
        return operations.build();
    }

    protected final Set<String> patchEntityNames(final JsonNode patchRequestContent) {
        final var patchedResourceNames = ImmutableSet.<String>builder();
        for (final JsonNode node : patchRequestContent) {
            if (node.has("path")) {
                final var s = JsonPointer.compile(node.get("path").asText());
                patchedResourceNames.add(s.getMatchingProperty());
            }
        }
        return patchedResourceNames.build();
    }

    protected final ValidationResult<SecurityConfiguration> processPutRequest(final RestRequest request) throws IOException {
        final String entityName = nameParam(request);
        if (entityName != null) {
            return processPutRequest(entityName, request);
        }
        return processBulkPutRequest(request);
    }

    protected final ValidationResult<SecurityConfiguration> processPutRequest(final String entityName, final RestRequest request)
        throws IOException {
        return endpointValidator.withRequiredEntityName(entityName)
            .map(ignore -> loadConfigurationWithEntityContent(entityName, request))
            .map(endpointValidator::onConfigChange)
            .map(this::addEntityToConfig);
    }

    private ValidationResult<SecurityConfiguration> processBulkPutRequest(final RestRequest request) throws IOException {
        final JsonNode requestContent;
        try {
            requestContent = Utils.toJsonNode(request.content().utf8ToString());
        } catch (IOException e) {
            return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage("Request body must be valid JSON."));
        }
        if (requestContent.isObject() == false || requestContent.isEmpty()) {
            return ValidationResult.error(
                RestStatus.BAD_REQUEST,
                badRequestMessage("Request body must be a non-empty object keyed by resource name.")
            );
        }
        final int maxEntries = clusterService.getClusterSettings().get(SecuritySettings.RESTAPI_BULK_MAX_ENTRIES);
        if (requestContent.size() > maxEntries) {
            return ValidationResult.error(
                RestStatus.BAD_REQUEST,
                badRequestMessage("Request contains " + requestContent.size() + " resources; the maximum is " + maxEntries + ".")
            );
        }

        return loadConfiguration(getConfigType(), false, false).map(
            configuration -> validateAndAddEntities(request, requestContent, configuration)
        );
    }

    private ValidationResult<SecurityConfiguration> validateAndAddEntities(
        final RestRequest request,
        final JsonNode requestContent,
        final SecurityDynamicConfiguration<?> configuration
    ) throws IOException {
        final List<SecurityConfiguration> securityConfigurations = new ArrayList<>(requestContent.size());
        for (final var entity : requestContent.properties()) {
            final String entityName = entity.getKey();
            final JsonNode entityContent = entity.getValue();
            final var entityNameValidation = endpointValidator.withRequiredEntityName(entityName.isEmpty() ? null : entityName);
            if (entityNameValidation.isValid() == false) {
                return ValidationResult.error(entityNameValidation.status(), entityNameValidation.errorMessage());
            }
            if (entityContent.isObject() == false) {
                return ValidationResult.error(
                    RestStatus.BAD_REQUEST,
                    badRequestMessage("Resource '" + entityName + "' must be a JSON object.")
                );
            }

            final var contentValidation = endpointValidator.createRequestContentValidator(entityName)
                .withOriginalContent(DefaultObjectMapper.objectMapper().valueToTree(configuration.getCEntry(entityName)))
                .validate(request, entityContent);
            if (contentValidation.isValid() == false) {
                return ValidationResult.error(contentValidation.status(), contentValidation.errorMessage());
            }
            securityConfigurations.add(SecurityConfiguration.of(entityContent, entityName, configuration));
        }
        final var changeValidation = endpointValidator.onConfigChange(securityConfigurations);
        if (changeValidation.isValid() == false) {
            return ValidationResult.error(changeValidation.status(), changeValidation.errorMessage());
        }

        for (final var entity : requestContent.properties()) {
            configuration.putCObject(entity.getKey(), Utils.toConfigObject(entity.getValue(), configuration.getImplementingClass()));
        }
        return ValidationResult.success(SecurityConfiguration.of(null, configuration));
    }

    protected final ValidationResult<SecurityConfiguration> addEntityToConfig(final SecurityConfiguration securityConfiguration)
        throws IOException {
        final var configuration = securityConfiguration.configuration();
        final var entityObjectConfig = Utils.toConfigObject(securityConfiguration.requestContent(), configuration.getImplementingClass());
        configuration.putCObject(securityConfiguration.entityName(), entityObjectConfig);
        return ValidationResult.success(securityConfiguration);
    }

    final void saveOrUpdateConfiguration(
        final Client client,
        final SecurityDynamicConfiguration<?> configuration,
        final OnSucessActionListener<IndexResponse> onSucessActionListener
    ) {
        saveAndUpdateConfigsAsync(securityApiDependencies, client, getConfigType(), configuration, onSucessActionListener);
    }

    protected final String nameParam(final RestRequest request) {
        final String name = request.param("name");
        if (Strings.isNullOrEmpty(name)) {
            return null;
        }
        return name;
    }

    protected final ValidationResult<SecurityConfiguration> loadConfigurationWithRequestContent(
        final String entityName,
        final RestRequest request
    ) throws IOException {
        return endpointValidator.createRequestContentValidator()
            .validate(request)
            .map(
                content -> loadConfiguration(getConfigType(), false, false).map(
                    configuration -> ValidationResult.success(SecurityConfiguration.of(content, entityName, configuration))
                )
            );
    }

    /**
     * Loads the configuration and validates a request body that replaces the named entity.
     * Values that the stored entity already holds count as stored, not as new input.
     *
     * @param entityName the entity that the body replaces
     * @param request the request that carries the body
     * @return the body and the loaded configuration, or the validation error
     */
    protected final ValidationResult<SecurityConfiguration> loadConfigurationWithEntityContent(
        final String entityName,
        final RestRequest request
    ) throws IOException {
        return loadConfiguration(getConfigType(), false, false).map(
            configuration -> endpointValidator.createRequestContentValidator()
                .withOriginalContent(DefaultObjectMapper.objectMapper().valueToTree(configuration.getCEntry(entityName)))
                .validate(request)
                .map(content -> ValidationResult.success(SecurityConfiguration.of(content, entityName, configuration)))
        );
    }

    protected final ValidationResult<SecurityConfiguration> loadConfiguration(final String entityName, final boolean logComplianceEvent)
        throws IOException {
        return loadConfiguration(getConfigType(), false, logComplianceEvent).map(
            configuration -> ValidationResult.success(SecurityConfiguration.of(entityName, configuration))
        );
    }

    protected ValidationResult<SecurityDynamicConfiguration<?>> loadConfiguration(
        final CType<?> cType,
        boolean omitSensitiveData,
        final boolean logComplianceEvent
    ) {
        SecurityDynamicConfiguration<?> configuration;
        if (omitSensitiveData) {
            configuration = loadAndRedact(cType, logComplianceEvent);
        } else {
            configuration = load(cType, logComplianceEvent);
        }
        if (configuration.getSeqNo() < 0) {

            return ValidationResult.error(
                RestStatus.FORBIDDEN,
                forbiddenMessage(
                    "Security index need to be updated to support '" + getConfigType().toLCString() + "'. Use SecurityAdmin to populate."
                )
            );
        }
        if (omitSensitiveData) {
            if (!securityApiDependencies.restApiAuthorizationEvaluator().isCurrentUserAdminFor(endpoint)) {
                configuration.removeHidden();
            }
            configuration.clearHashes();
            configuration.set_meta(null);
        }
        return ValidationResult.success(configuration);
    }

    protected final ValidationResult<Pair<User, TransportAddress>> withUserAndRemoteAddress() {
        final var userAndRemoteAddress = Utils.userAndRemoteAddressFrom(threadPool.getThreadContext());
        if (userAndRemoteAddress.getLeft() == null) {
            return ValidationResult.error(RestStatus.UNAUTHORIZED, payload(RestStatus.UNAUTHORIZED, "Unauthorized"));
        }
        return ValidationResult.success(userAndRemoteAddress);
    }

    protected EndpointValidator createEndpointValidator() {
        // Pessimistic Validator. All CRUD actions are forbidden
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
            public ValidationResult<SecurityConfiguration> onConfigDelete(SecurityConfiguration securityConfiguration) throws IOException {

                return ValidationResult.error(RestStatus.FORBIDDEN, forbiddenMessage("Access denied"));
            }

            @Override
            public ValidationResult<SecurityConfiguration> onConfigLoad(SecurityConfiguration securityConfiguration) throws IOException {

                return ValidationResult.error(RestStatus.FORBIDDEN, forbiddenMessage("Access denied"));
            }

            @Override
            public ValidationResult<SecurityConfiguration> onConfigChange(SecurityConfiguration securityConfiguration) throws IOException {

                return ValidationResult.error(RestStatus.FORBIDDEN, forbiddenMessage("Access denied"));
            }

            @Override
            public RequestContentValidator createRequestContentValidator(Object... params) {
                return RequestContentValidator.NOOP_VALIDATOR;
            }
        };
    }

    protected abstract CType<?> getConfigType();

    protected final SecurityDynamicConfiguration<?> load(final CType<?> config, boolean logComplianceEvent) {
        SecurityDynamicConfiguration<?> loaded = securityApiDependencies.configurationRepository()
            .getConfigurationsFromIndex(List.of(config), logComplianceEvent)
            .get(config)
            .deepClone();
        return DynamicConfigFactory.addStatics(loaded);
    }

    protected final SecurityDynamicConfiguration<?> loadAndRedact(final CType<?> config, boolean logComplianceEvent) {
        SecurityDynamicConfiguration<?> loaded = securityApiDependencies.configurationRepository()
            .getConfigurationsFromIndex(List.of(config), logComplianceEvent)
            .get(config)
            .deepCloneWithRedaction();
        return DynamicConfigFactory.addStatics(loaded);
    }

    protected boolean ensureIndexExists() {
        return clusterService.state().metadata().hasConcreteIndex(securityApiDependencies.securityIndexName());
    }

    abstract static class OnSucessActionListener<Response> implements ActionListener<Response> {

        private final RestChannel channel;

        public OnSucessActionListener(RestChannel channel) {
            super();
            this.channel = channel;
        }

        @Override
        public final void onFailure(Exception e) {
            if (ExceptionsHelper.unwrapCause(e) instanceof VersionConflictEngineException) {
                conflict(channel, e.getMessage());
            } else {
                internalServerError(channel, "Error " + e.getMessage());
            }
        }

    }

    public static ActionFuture<IndexResponse> saveAndUpdateConfigs(
        final SecurityApiDependencies dependencies,
        final Client client,
        final CType<?> cType,
        final SecurityDynamicConfiguration<?> configuration
    ) {
        final var request = createIndexRequestForConfig(dependencies, cType, configuration);
        return client.index(request);
    }

    public static void saveAndUpdateConfigsAsync(
        final SecurityApiDependencies dependencies,
        final Client client,
        final CType<?> cType,
        final SecurityDynamicConfiguration<?> configuration,
        final ActionListener<IndexResponse> actionListener
    ) {
        final var ir = createIndexRequestForConfig(dependencies, cType, configuration);
        client.index(ir, new ConfigUpdatingActionListener<>(new String[] { cType.toLCString() }, client, actionListener));
    }

    /**
     * One config document in a {@link #saveConfigsInOrderAsync} batch. {@code original} is written back if a later write in
     * the batch fails.
     */
    public record ConfigWrite(CType<?> cType, SecurityDynamicConfiguration<?> original, SecurityDynamicConfiguration<?> updated) {
    }

    /**
     * A {@link #saveConfigsInOrderAsync} batch failed and the security index or the nodes' loaded configuration may not match
     * the state before the batch. {@link #notRestored()} lists the config types still holding the batch's update; it is empty
     * when every write was restored but reloading the restored configuration failed.
     */
    public static class PartiallyAppliedConfigWriteException extends OpenSearchException {
        private final List<String> notRestored;

        PartiallyAppliedConfigWriteException(final String message, final Throwable cause, final List<String> notRestored) {
            super(message, cause);
            this.notRestored = List.copyOf(notRestored);
        }

        public List<String> notRestored() {
            return notRestored;
        }
    }

    /**
     * Writes several config documents one at a time, in order. The security index has no multi-document transaction, so
     * when a write fails the completed ones are restored in reverse order before the failure is reported; if a restore fails
     * too, the listener gets a {@link PartiallyAppliedConfigWriteException}. After a failure this method reloads every type it
     * wrote. After success it reloads nothing: the caller must call {@link #reloadConfigs} for the written types, which lets it
     * act on the completed write first, for example to audit it.
     */
    public static void saveConfigsInOrderAsync(
        final SecurityApiDependencies dependencies,
        final Client client,
        final List<ConfigWrite> writes,
        final ActionListener<Void> listener
    ) {
        writeNext(dependencies, client, writes, new ArrayList<>(), listener);
    }

    /** Reloads the given config types on every node, using the same reload and failure handling as {@link ConfigUpdatingActionListener}. */
    public static void reloadConfigs(final Client client, final String[] cTypes, final ActionListener<Void> listener) {
        new ConfigUpdatingActionListener<Void>(cTypes, client, listener).onResponse(null);
    }

    /** The config type names of {@code writes}, in order. */
    static List<String> configTypeNames(final List<ConfigWrite> writes) {
        final List<String> names = new ArrayList<>();
        for (final ConfigWrite write : writes) {
            names.add(write.cType().toLCString());
        }
        return names;
    }

    private static void writeNext(
        final SecurityApiDependencies dependencies,
        final Client client,
        final List<ConfigWrite> writes,
        final List<IndexResponse> completed,
        final ActionListener<Void> listener
    ) {
        if (completed.size() == writes.size()) {
            listener.onResponse(null);
            return;
        }
        final var write = writes.get(completed.size());
        client.index(createIndexRequestForConfig(dependencies, write.cType(), write.updated()), ActionListener.wrap(response -> {
            completed.add(response);
            writeNext(dependencies, client, writes, completed, listener);
        }, failure -> {
            if (completed.isEmpty()) {
                // Nothing was written, so there is nothing to undo or reload.
                listener.onFailure(failure);
            } else {
                undoCompleted(dependencies, client, writes, completed, completed.size() - 1, failure, listener);
            }
        }));
    }

    private static void undoCompleted(
        final SecurityApiDependencies dependencies,
        final Client client,
        final List<ConfigWrite> writes,
        final List<IndexResponse> completed,
        final int index,
        final Exception failure,
        final ActionListener<Void> listener
    ) {
        if (index < 0) {
            reloadAfterFailure(client, writes, completed, failure, listener);
            return;
        }
        // Guarded by the _seq_no of our own write, so a change someone else made since then is never overwritten.
        final var original = writes.get(index).original().deepClone();
        original.setSeqNo(completed.get(index).getSeqNo());
        original.setPrimaryTerm(completed.get(index).getPrimaryTerm());
        client.index(
            createIndexRequestForConfig(dependencies, writes.get(index).cType(), original),
            ActionListener.wrap(
                ignored -> undoCompleted(dependencies, client, writes, completed, index - 1, failure, listener),
                undoFailure -> {
                    final var notRestored = configTypeNames(writes.subList(0, index + 1));
                    final var partial = new PartiallyAppliedConfigWriteException(
                        "Writes to " + notRestored + " could not be undone after a failed write: " + failure.getMessage(),
                        failure,
                        notRestored
                    );
                    partial.addSuppressed(undoFailure);
                    reloadAfterFailure(client, writes, completed, partial, listener);
                }
            )
        );
    }

    /**
     * Reloads every type the batch wrote, whether or not it was restored, so all nodes serve what the index now holds, then
     * reports {@code failure}. A failed reload after a full restore is reported as a {@link PartiallyAppliedConfigWriteException}
     * with nothing left unrestored, since some nodes may still serve the intermediate state.
     */
    private static void reloadAfterFailure(
        final Client client,
        final List<ConfigWrite> writes,
        final List<IndexResponse> completed,
        final Exception failure,
        final ActionListener<Void> listener
    ) {
        final String[] written = configTypeNames(writes.subList(0, completed.size())).toArray(new String[0]);
        reloadConfigs(client, written, ActionListener.wrap(ignored -> listener.onFailure(failure), reloadFailure -> {
            if (failure instanceof PartiallyAppliedConfigWriteException) {
                failure.addSuppressed(reloadFailure);
                listener.onFailure(failure);
                return;
            }
            final var partial = new PartiallyAppliedConfigWriteException(
                "Writes to " + List.of(written) + " were restored but reloading them across nodes failed: " + reloadFailure.getMessage(),
                failure,
                List.of()
            );
            partial.addSuppressed(reloadFailure);
            listener.onFailure(partial);
        }));
    }

    /**
     * Build the {@link IndexRequest} that persists a {@link SecurityDynamicConfiguration} document
     * to the security index. Exposed for reuse by the async task path
     * ({@link org.opensearch.security.action.configupdate.TransportSecurityConfigWriteAction}) so
     * that the sync and async write flows share one implementation.
     */
    public static IndexRequest createIndexRequestForConfig(
        final SecurityApiDependencies dependencies,
        final CType<?> cType,
        final SecurityDynamicConfiguration<?> configuration
    ) {
        configuration.removeStatic();
        final BytesReference content;
        try {
            content = XContentHelper.toXContent(configuration, XContentType.JSON, ToXContent.EMPTY_PARAMS, false);
        } catch (final IOException e) {
            throw ExceptionsHelper.convertToOpenSearchException(e);
        }

        return new IndexRequest(dependencies.securityIndexName()).id(cType.toLCString())
            .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
            .setIfSeqNo(configuration.getSeqNo())
            .setIfPrimaryTerm(configuration.getPrimaryTerm())
            .source(cType.toLCString(), content);
    }

    /**
     * Wraps an {@link ActionListener} so that after a successful config-index write it fans a
     * {@link ConfigUpdateAction} out to every node, and only completes the delegate listener once
     * every node has acknowledged the reload. Exposed for reuse by the async task path — sync and
     * async writes both go through this listener so their completion semantics stay in lockstep.
     */
    public static class ConfigUpdatingActionListener<Response> implements ActionListener<Response> {
        private final String[] cTypes;
        private final Client client;
        private final ActionListener<Response> delegate;

        public ConfigUpdatingActionListener(String[] cTypes, Client client, ActionListener<Response> delegate) {
            this.cTypes = Objects.requireNonNull(cTypes, "cTypes must not be null");
            this.client = Objects.requireNonNull(client, "client must not be null");
            this.delegate = Objects.requireNonNull(delegate, "delegate must not be null");
        }

        @Override
        public void onResponse(Response response) {

            final ConfigUpdateRequest cur = new ConfigUpdateRequest(cTypes);

            client.execute(ConfigUpdateAction.INSTANCE, cur, new ActionListener<ConfigUpdateResponse>() {
                @Override
                public void onResponse(final ConfigUpdateResponse ur) {
                    if (ur.hasFailures()) {
                        delegate.onFailure(ur.failures().get(0));
                        return;
                    }
                    delegate.onResponse(response);
                }

                @Override
                public void onFailure(final Exception e) {
                    delegate.onFailure(e);
                }
            });

        }

        @Override
        public void onFailure(Exception e) {
            delegate.onFailure(e);
        }

    }

    @Override
    protected final RestChannelConsumer prepareRequest(RestRequest request, NodeClient client) throws IOException {

        RestRequest filteredRequest = getFilteredRequest(request);

        // Skip PATCH because filtering only supports JSON object bodies, not arrays.
        RestRequest auditLogRequest = (request.method() != Method.PATCH) ? filteredRequest : request;

        // consume all parameters first so we can return a correct HTTP status,
        // not 400
        consumeParameters(request);
        // Consume the async opt-in flag centrally (not in consumeParameters), so subclasses that
        // override consumeParameters — and don't call super — still don't reject
        // ?wait_for_completion=... as an unrecognized parameter.
        request.paramAsBoolean("wait_for_completion", true);

        // check if .opendistro_security index has been initialized
        if (!ensureIndexExists()) {
            return channel -> internalServerError(channel, RequestContentValidator.ValidationError.SECURITY_NOT_INITIALIZED.message());
        }

        // check if request is authorized
        final String authError = securityApiDependencies.restApiAuthorizationEvaluator().checkAccessPermissions(request, endpoint);

        final User user = threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        final String userName = user == null ? null : user.getName();
        if (authError != null) {
            LOGGER.error("No permission to access REST API: " + authError);
            securityApiDependencies.auditLog().logMissingPrivileges(authError, userName, SecurityRequestFactory.from(auditLogRequest));
            // for rest request
            request.params().clear();
            return channel -> forbidden(channel, "No permission to access REST API: " + authError);
        } else {
            securityApiDependencies.auditLog().logGrantedPrivileges(userName, SecurityRequestFactory.from(auditLogRequest));
        }

        // Shared by all endpoint handlers, including overrides and asynchronous config writes.
        final var requestValidation = SecurityApiRequestValidator.validate(request);
        if (!requestValidation.isValid()) {
            return channel -> Responses.response(channel, requestValidation.status(), requestValidation.errorMessage());
        }

        final var originalUserAndRemoteAddress = Utils.userAndRemoteAddressFrom(threadPool.getThreadContext());
        final Object originalOrigin = threadPool.getThreadContext().getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN);

        return channel -> threadPool.generic().submit(() -> {
            try (StoredContext ignore = threadPool.getThreadContext().stashContext()) {
                threadPool.getThreadContext().putHeader(ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER, "true");
                threadPool.getThreadContext()
                    .putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, originalUserAndRemoteAddress.getLeft());
                threadPool.getThreadContext()
                    .putTransient(ConfigConstants.OPENDISTRO_SECURITY_REMOTE_ADDRESS, originalUserAndRemoteAddress.getRight());
                threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, originalOrigin);

                requestHandlers = Optional.ofNullable(requestHandlers).orElseGet(requestHandlersBuilder::build);
                final var requestHandler = requestHandlers.getOrDefault(request.method(), methodNotImplementedHandler);
                requestHandler.handle(channel, request, client);
            } catch (Exception e) {
                LOGGER.error("Error processing request {}", request, e);
                try {
                    channel.sendResponse(new BytesRestResponse(channel, e));
                } catch (IOException ioe) {
                    throw ExceptionsHelper.convertToOpenSearchException(e);
                }
            }
        });
    }

    /**
     * Consume all defined parameters for the request. Before we handle the
     * request in subclasses where we actually need the parameter, some global
     * checks are performed, e.g. check whether the .security_index index exists. Thus, the
     * parameter(s) have not been consumed, and OpenSearch will always return a 400 with
     * an internal error message.
     *
     * @param request
     */
    protected void consumeParameters(final RestRequest request) {
        request.param("name");
        request.param(PaginationRequestParser.PARAM_SIZE);
        request.param(PaginationRequestParser.PARAM_SORT);
        request.param(PaginationRequestParser.PARAM_NEXT_TOKEN);
    }

    @Override
    public String getName() {
        return getClass().getSimpleName();
    }

    @Override
    public boolean canTripCircuitBreaker() {
        return false;
    }

    @Override
    public Set<String> getFilteredFields() {
        return Set.of("password", "current_password");
    }

}
