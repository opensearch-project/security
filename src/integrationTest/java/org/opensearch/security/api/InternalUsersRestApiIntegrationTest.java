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

package org.opensearch.security.api;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.google.common.collect.ImmutableMap;
import org.apache.http.HttpStatus;
import org.junit.Assert;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.Strings;
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.dlic.rest.api.Endpoint;
import org.opensearch.security.dlic.rest.api.pagination.PaginationRequestParser;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;

import tools.jackson.databind.JsonNode;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.not;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.opensearch.security.api.PatchPayloadHelper.addOp;
import static org.opensearch.security.api.PatchPayloadHelper.patch;
import static org.opensearch.security.api.PatchPayloadHelper.replaceOp;
import static org.opensearch.security.dlic.rest.api.InternalUsersApiAction.RESTRICTED_FROM_USERNAME;
import static org.opensearch.test.framework.matcher.RestMatchers.isBadRequest;
import static org.opensearch.test.framework.matcher.RestMatchers.isCreated;
import static org.opensearch.test.framework.matcher.RestMatchers.isForbidden;
import static org.opensearch.test.framework.matcher.RestMatchers.isNotFound;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;
import static org.opensearch.test.framework.matcher.RestMatchers.isUnauthorized;

public class InternalUsersRestApiIntegrationTest extends AbstractConfigEntityApiIntegrationTest {

    final static String REST_API_ADMIN_INTERNAL_USERS_ONLY = "rest_api_admin_iternal_users_only";

    private final static String SERVICE_ACCOUNT_USER = "service_account_user";

    private final static String SERVICE_ACCOUNT_PASSWORD_MESSAGE =
        "A password cannot be provided for a service account. Failed to register service account: ";

    private final static String SERVICE_ACCOUNT_HASH_MESSAGE =
        "A password hash cannot be provided for service account. Failed to register service account: ";

    private final static ToXContentObject SERVICE_ATTRIBUTES = (builder, params) -> builder.startObject()
        .field("service", "true")
        .endObject();

    private final static String HIDDEN_ROLE = "hidden-role";

    private final static String RESERVED_ROLE = "reserved-role";

    private final static String SOME_ROLE = "some-role";

    private final static String LEGACY_EMPTY_BACKEND_ROLES_USER = "legacy_empty_backend_roles_user";

    @ClassRule
    public static LocalCluster localCluster = clusterBuilder().users(
        new TestSecurityConfig.User(SERVICE_ACCOUNT_USER).attr("service", "true").attr("enabled", "true"),
        new TestSecurityConfig.User(REST_API_ADMIN_INTERNAL_USERS_ONLY).referencedRoles(
            new TestSecurityConfig.Role(REST_API_ADMIN_INTERNAL_USERS_ONLY)
        ).roles(new TestSecurityConfig.Role("rest_admin_role").clusterPermissions(restAdminPermission(Endpoint.INTERNALUSERS))),
        new TestSecurityConfig.User(LEGACY_EMPTY_BACKEND_ROLES_USER).backendRoles("", "admin")
    )
        .roles(
            new TestSecurityConfig.Role(HIDDEN_ROLE).hidden(true),
            new TestSecurityConfig.Role(RESERVED_ROLE).reserved(true),
            new TestSecurityConfig.Role(SOME_ROLE),
            new TestSecurityConfig.Role(REST_API_ADMIN_INTERNAL_USERS_ONLY)
        )
        .build();

    public InternalUsersRestApiIntegrationTest() {
        super("internalusers", new TestDescriptor() {

            @Override
            public ToXContentObject entityPayload(Boolean hidden, Boolean reserved, Boolean _static) {
                return internalUser(hidden, reserved, _static, "rv2fR924a149ava32", null, null, null);
            }

            @Override
            public String entityJsonProperty() {
                return "backend_roles";
            }

            @Override
            public ToXContentObject jsonPropertyPayload() {
                return (builder, params) -> builder.startArray().value("a").endArray();
            }

            @Override
            public Optional<String> restAdminLimitedUser() {
                return Optional.of(REST_API_ADMIN_INTERNAL_USERS_ONLY);
            }
        });
    }

    @Test
    public void forbiddenForRegularUsers() throws Exception {
        super.forbiddenForRegularUsers(localCluster);
    }

    @Test
    public void availableForAdminUser() throws Exception {
        super.availableForAdminUser(localCluster);
    }

    @Test
    public void availableForTLSAdminUser() throws Exception {
        super.availableForTLSAdminUser(localCluster);
    }

    @Test
    public void availableForRESTAdminUser() throws Exception {
        super.availableForRESTAdminUser(localCluster);
    }

    static ToXContentObject internalUserWithPassword(final String password) {
        return internalUser(null, null, null, password, null, null, null);
    }

    static ToXContentObject internalUser(
        final Boolean hidden,
        final Boolean reserved,
        final String password,
        final ToXContentObject backendRoles,
        final ToXContentObject attributes,
        final ToXContentObject securityRoles
    ) {
        return internalUser(hidden, reserved, null, password, backendRoles, attributes, securityRoles);
    }

    static ToXContentObject internalUser(
        final String password,
        final ToXContentObject backendRoles,
        final ToXContentObject attributes,
        final ToXContentObject securityRoles
    ) {
        return internalUser(null, null, null, password, backendRoles, attributes, securityRoles);
    }

    static ToXContentObject internalUser(
        final Boolean hidden,
        final Boolean reserved,
        final Boolean _static,
        final String password,
        final ToXContentObject backendRoles,
        final ToXContentObject attributes,
        final ToXContentObject securityRoles
    ) {
        return (builder, params) -> {
            builder.startObject();
            if (hidden != null) {
                builder.field("hidden", hidden);
            }
            if (reserved != null) {
                builder.field("reserved", reserved);
            }
            if (_static != null) {
                builder.field("static", _static);
            }
            if (password == null) {
                builder.field("password").nullValue();
            } else {
                builder.field("password", password);
            }
            if (backendRoles != null) {
                builder.field("backend_roles");
                backendRoles.toXContent(builder, params);
            }
            if (attributes != null) {
                builder.field("attributes", attributes);
            }
            if (securityRoles != null) {
                builder.field("opendistro_security_roles");
                securityRoles.toXContent(builder, params);
            }
            return builder.endObject();
        };
    }

    static ToXContentObject defaultServiceUser() {
        return serviceUser(null, null, null); // default user is disabled
    }

    static ToXContentObject serviceUserWithPassword(final Boolean enabled, final String password) {
        return serviceUser(enabled, password, null);
    }

    static ToXContentObject serviceUserWithHash(final Boolean enabled, final String hash) {
        return serviceUser(enabled, null, hash);
    }

    static ToXContentObject serviceUser(final Boolean enabled) {
        return serviceUser(enabled, null, null);
    }

    static ToXContentObject serviceUser(final Boolean enabled, final String password, final String hash) {
        return (builder, params) -> {
            builder.startObject();
            if (password != null) {
                builder.field("password", password);
            }
            if (hash != null) {
                builder.field("hash", hash);
            }
            final var attributes = ImmutableMap.builder().put("service", "true");
            if (enabled != null) {
                attributes.put("enabled", enabled);
            }
            builder.field("attributes", attributes.build());
            return builder.endObject();
        };
    }

    @Override
    void verifyBadRequestOperations(TestRestClient client) throws Exception {
        // bad query string parameter name
        assertThat(client.get(apiPath() + "?aaaaa=bbbbb"), isBadRequest());
        final var predefinedUserName = randomAsciiAlphanumOfLength(4);
        assertThat(
            client.putJson(
                apiPath(predefinedUserName),
                internalUser(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH), configJsonArray(generateArrayValues(false)), null, null)
            ),
            isCreated()
        );
        invalidJson(client, predefinedUserName);
    }

    void invalidJson(final TestRestClient client, final String predefinedUserName) throws Exception {
        // put
        assertThat(client.putJson(apiPath(randomAsciiAlphanumOfLength(5)), EMPTY_BODY), isBadRequest());
        assertThat(client.putJson(apiPath(randomAsciiAlphanumOfLength(5)), (builder, params) -> {
            builder.startObject();
            builder.field("backend_roles");
            randomConfigArray(false).toXContent(builder, params);
            builder.field("backend_roles");
            randomConfigArray(false).toXContent(builder, params);
            return builder.endObject();
        }), isBadRequest());
        HttpResponse response = client.putJson(apiPath(randomAsciiAlphanumOfLength(5)), (builder, params) -> {
            builder.startObject();
            builder.field("unknown_json_property");
            configJsonArray("a", "b").toXContent(builder, params);
            builder.field("backend_roles");
            randomConfigArray(false).toXContent(builder, params);
            return builder.endObject();
        });
        assertThat(response, isBadRequest());
        assertInvalidKeys(response, "unknown_json_property");

        response = client.putJson(
            apiPath(randomAsciiAlphanumOfLength(10)),
            (builder, params) -> builder.startObject()
                .field("password", configJsonArray("a", "b"))
                .field("hash")
                .nullValue()
                .field("backend_roles", "c")
                .field("attributes", "d")
                .field("opendistro_security_roles", "e")
                .endObject()
        );
        assertThat(
            response,
            isBadRequest().withAttribute("/status", "error")
                .withAttribute("/password", "String expected")
                .withAttribute("/hash", "String expected")
                .withAttribute("/backend_roles", "Array expected")
                .withAttribute("/attributes", "Object expected")
                .withAttribute("/opendistro_security_roles", "Array expected")
        );
        assertNullValuesInArray(
            client.putJson(
                apiPath(randomAsciiAlphanumOfLength(10)),
                (builder, params) -> builder.startObject().field("backend_roles", configJsonArray(generateArrayValues(true))).endObject()
            )
        );
        assertNullValuesInArray(
            client.putJson(
                apiPath(randomAsciiAlphanumOfLength(10)),
                (builder, params) -> builder.startObject().field("backend_roles", configJsonArray("a", "")).endObject()
            )
        );
        // patch
        assertThat(client.patch(apiPath(), patch(addOp(randomAsciiAlphanumOfLength(10), EMPTY_BODY))), isBadRequest());
        for (String field : List.of("opendistro_security_roles", "backend_roles", "attributes")) {

            assertThat(client.patch(apiPath(predefinedUserName), patch(replaceOp(field, EMPTY_BODY))), isBadRequest());
        }
        assertThat(client.patch(apiPath(), patch(addOp(randomAsciiAlphanumOfLength(5), (ToXContentObject) (builder, params) -> {
            builder.startObject();
            builder.field("unknown_json_property");
            configJsonArray("a", "b").toXContent(builder, params);
            builder.field("backend_roles");
            randomConfigArray(false).toXContent(builder, params);
            return builder.endObject();
        }))), isBadRequest());
        assertWrongDataType(
            client.patch(
                apiPath(),
                patch(
                    addOp(
                        randomAsciiAlphanumOfLength(10),
                        (ToXContentObject) (builder, params) -> builder.startObject()
                            .field("password", configJsonArray("a", "b"))
                            .field("hash")
                            .nullValue()
                            .field("backend_roles", "c")
                            .field("attributes", "d")
                            .field("opendistro_security_roles", "e")
                            .endObject()
                    )
                )
            ),
            Map.of(
                "password",
                "String expected",
                "hash",
                "String expected",
                "backend_roles",
                "Array expected",
                "attributes",
                "Object expected",
                "opendistro_security_roles",
                "Array expected"
            )
        );
        // TODO related to issue #4426
        assertWrongDataType(
            client.patch(apiPath(predefinedUserName), patch(replaceOp("backend_roles", "a"))),
            Map.of("backend_roles", "Array expected")
        );
        assertNullValuesInArray(
            client.patch(
                apiPath(),
                patch(
                    addOp(
                        randomAsciiAlphanumOfLength(5),
                        internalUser(randomAsciiAlphanumOfLength(10), randomConfigArray(true), null, randomConfigArray(true))
                    )
                )
            )
        );
        // TODO related to issue #4426
        assertNullValuesInArray(client.patch(apiPath(predefinedUserName), patch(replaceOp("backend_roles", randomConfigArray(true)))));
    }

    @Override
    void verifyCrudOperations(Boolean hidden, Boolean reserved, TestRestClient client) throws Exception {
        for (ToXContentObject attributes : attributesOptions()) {
            for (ToXContentObject securityRoles : securityRolesOptions()) {
                verifyCrudOperationsForCombination(hidden, reserved, client, attributes, securityRoles);
            }
        }
    }

    void verifyCrudOperationsForCombination(
        Boolean hidden,
        Boolean reserved,
        TestRestClient client,
        ToXContentObject attributes,
        ToXContentObject securityRoles
    ) throws Exception {
        // put
        final var usernamePut = randomAsciiAlphanumOfLength(10);
        final var newUserJsonPut = internalUser(
            hidden,
            reserved,
            randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH),
            randomConfigArray(false),
            attributes,
            securityRoles
        );
        assertThat(client.putJson(apiPath(usernamePut), newUserJsonPut), isCreated());
        assertInternalUser(
            ok(() -> client.get(apiPath(usernamePut))).bodyAsJsonNode().get(usernamePut),
            hidden,
            reserved,
            Strings.toString(XContentType.JSON, newUserJsonPut)
        );
        final var updatedUserJsonPut = internalUser(
            hidden,
            reserved,
            randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH),
            randomConfigArray(false),
            attributes,
            securityRoles
        );
        assertThat(client.putJson(apiPath(usernamePut), updatedUserJsonPut), isOk());
        assertInternalUser(
            ok(() -> client.get(apiPath(usernamePut))).bodyAsJsonNode().get(usernamePut),
            hidden,
            reserved,
            Strings.toString(XContentType.JSON, updatedUserJsonPut)
        );
        assertThat(client.delete(apiPath(usernamePut)), isOk());
        assertThat(client.get(apiPath(usernamePut)), isNotFound());
        // patch
        // TODO related to issue #4426
        final var usernamePatch = randomAsciiAlphanumOfLength(10);
        final var newUserJsonPatch = internalUser(
            hidden,
            reserved,
            randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH),
            configJsonArray("a", "b"),
            (builder, params) -> builder.startObject().endObject(),
            configJsonArray()
        );
        assertThat(client.patch(apiPath(), patch(addOp(usernamePatch, newUserJsonPatch))), isOk());
        assertInternalUser(
            ok(() -> client.get(apiPath(usernamePatch))).bodyAsJsonNode().get(usernamePatch),
            hidden,
            reserved,
            Strings.toString(XContentType.JSON, newUserJsonPatch)
        );
        assertThat(client.patch(apiPath(usernamePatch), patch(replaceOp("backend_roles", configJsonArray("c", "d")))), isOk());
        assertThat(
            client.patch(
                apiPath(usernamePatch),
                patch(addOp("attributes", (ToXContentObject) (builder, params) -> builder.startObject().field("a", "b").endObject()))
            ),
            isOk()
        );
        assertThat(
            client.patch(apiPath(usernamePatch), patch(addOp("opendistro_security_roles", configJsonArray(RESERVED_ROLE, SOME_ROLE)))),
            isOk()
        );
    }

    List<ToXContentObject> attributesOptions() {
        return List.of(
            (builder, params) -> builder.startObject().endObject(),
            (builder, params) -> builder.startObject().field("a", "b").field("c", "d").endObject()
        );
    }

    List<ToXContentObject> securityRolesOptions() {
        return List.of(configJsonArray(), configJsonArray(SOME_ROLE, RESERVED_ROLE));
    }

    void assertInternalUser(
        final JsonNode actualObjectNode,
        final Boolean hidden,
        final Boolean reserved,
        final String expectedInternalUserJson
    ) throws IOException {
        final var expectedObjectNode = DefaultObjectMapper.readTree(expectedInternalUserJson);
        final var expectedHidden = hidden != null && hidden;
        final var expectedReserved = reserved != null && reserved;
        assertThat(actualObjectNode.toPrettyString(), actualObjectNode.get("hidden").asBoolean(), is(expectedHidden));
        assertThat(actualObjectNode.toPrettyString(), actualObjectNode.get("reserved").asBoolean(), is(expectedReserved));
        assertThat(actualObjectNode.toPrettyString(), not(actualObjectNode.has("hash")));
        assertThat(actualObjectNode.toPrettyString(), actualObjectNode.get("backend_roles"), is(expectedObjectNode.get("backend_roles")));
        assertThat(actualObjectNode.toPrettyString(), actualObjectNode.get("attributes"), is(expectedObjectNode.get("attributes")));
        assertThat(
            actualObjectNode.toPrettyString(),
            actualObjectNode.get("opendistro_security_roles"),
            is(expectedObjectNode.get("opendistro_security_roles"))
        );
    }

    String filterBy(final String value) {
        return apiPath() + "?filterBy=" + value;
    }

    @Test
    public void filters() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertFilterByUsers(ok(() -> client.get(apiPath())), true, true);
            assertFilterByUsers(ok(() -> client.get(filterBy("any"))), true, true);
            assertFilterByUsers(ok(() -> client.get(filterBy("internal"))), false, true);
            assertFilterByUsers(ok(() -> client.get(filterBy("service"))), true, false);
            assertFilterByUsers(ok(() -> client.get(filterBy("something"))), true, true);
        }
    }

    void assertFilterByUsers(final HttpResponse response, final boolean hasServiceUser, final boolean hasInternalUser) {
        assertThat(response.getBody(), response.bodyAsJsonNode().has(SERVICE_ACCOUNT_USER), is(hasServiceUser));
        assertThat(response.getBody(), response.bodyAsJsonNode().has(NEW_USER.getName()), is(hasInternalUser));
    }

    @Test
    public void paginatedFilterByServiceReturnsOnlyServiceUsers() throws Exception {
        final String SIZE = PaginationRequestParser.PARAM_SIZE;
        final String FILTER_BY = "filterBy";
        final String NEXT = PaginationRequestParser.RESPONSE_NEXT_TOKEN_KEY;
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            // Collect all names from a full paginated traversal with filterBy=service
            final var allSeen = new ArrayList<String>();
            String nextToken = null;
            do {
                final String path = (nextToken == null)
                    ? apiPath() + "?" + SIZE + "=100&" + FILTER_BY + "=service"
                    : apiPath()
                        + "?"
                        + SIZE
                        + "=100&"
                        + FILTER_BY
                        + "=service&"
                        + PaginationRequestParser.PARAM_NEXT_TOKEN
                        + "="
                        + nextToken;
                final var body = ok(() -> client.get(path)).bodyAsJsonNode();
                assertThat("paginated response must have internalusers key", body.has("internalusers"), is(true));
                body.get("internalusers").propertyNames().forEach(allSeen::add);
                nextToken = body.get(NEXT).isNull() ? null : body.get(NEXT).asText();
            } while (nextToken != null);

            assertThat("service user must appear in filterBy=service paginated result", allSeen.contains(SERVICE_ACCOUNT_USER), is(true));
            assertThat(
                "internal user must NOT appear in filterBy=service paginated result",
                allSeen.contains(NEW_USER.getName()),
                is(false)
            );
        }
    }

    @Test
    public void paginatedFilterByInternalReturnsOnlyInternalUsers() throws Exception {
        final String SIZE = PaginationRequestParser.PARAM_SIZE;
        final String FILTER_BY = "filterBy";
        final String NEXT = PaginationRequestParser.RESPONSE_NEXT_TOKEN_KEY;
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            final var allSeen = new ArrayList<String>();
            String nextToken = null;
            do {
                final String path = (nextToken == null)
                    ? apiPath() + "?" + SIZE + "=100&" + FILTER_BY + "=internal"
                    : apiPath()
                        + "?"
                        + SIZE
                        + "=100&"
                        + FILTER_BY
                        + "=internal&"
                        + PaginationRequestParser.PARAM_NEXT_TOKEN
                        + "="
                        + nextToken;
                final var body = ok(() -> client.get(path)).bodyAsJsonNode();
                body.get("internalusers").propertyNames().forEach(allSeen::add);
                nextToken = body.get(NEXT).isNull() ? null : body.get(NEXT).asText();
            } while (nextToken != null);

            assertThat("internal user must appear in filterBy=internal paginated result", allSeen.contains(NEW_USER.getName()), is(true));
            assertThat(
                "service user must NOT appear in filterBy=internal paginated result",
                allSeen.contains(SERVICE_ACCOUNT_USER),
                is(false)
            );
        }
    }

    @Test
    public void userApiWithDotsInName() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            for (final var dottedUserName : List.of(".my.dotuser0", ".my.dot.user0")) {
                assertThat(
                    client.putJson(
                        apiPath(dottedUserName),
                        (builder, params) -> builder.startObject()
                            .field("password", randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                            .endObject()
                    ),
                    isCreated()
                );
            }
            for (final var dottedUserName : List.of(".my.dotuser1", ".my.dot.user1")) {
                assertThat(
                    client.putJson(
                        apiPath(dottedUserName),
                        (builder, params) -> builder.startObject()
                            .field("hash", passwordHasher.hash(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH).toCharArray()))
                            .endObject()
                    ),
                    isCreated()
                );
            }
            for (final var dottedUserName : List.of(".my.dotuser2", ".my.dot.user2")) {
                assertThat(
                    client.patch(
                        apiPath(),
                        patch(
                            addOp(
                                dottedUserName,
                                (ToXContentObject) (builder, params) -> builder.startObject()
                                    .field("password", randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                                    .endObject()
                            )
                        )
                    ),
                    isOk()
                );
            }
            for (final var dottedUserName : List.of(".my.dotuser3", ".my.dot.user3")) {
                assertThat(
                    client.patch(
                        apiPath(),
                        patch(
                            addOp(
                                dottedUserName,
                                (ToXContentObject) (builder, params) -> builder.startObject()
                                    .field("hash", passwordHasher.hash(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH).toCharArray()))
                                    .endObject()
                            )
                        )
                    ),
                    isOk()
                );
            }
        }
    }

    @Test
    public void noPasswordChange() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(
                client.putJson(
                    apiPath("user1"),
                    (builder, params) -> builder.startObject()
                        .field("hash", "$2a$12$n5nubfWATfQjSYHiWtUyeOxMIxFInUHOAx8VMmGmxFNPGpaBmeB.m")
                        .endObject()
                ),
                isCreated()
            );
            assertThat(
                client.putJson(
                    apiPath("user1"),
                    (builder, params) -> builder.startObject()
                        .field("hash", "$2a$12$n5nubfWATfQjSYHiWtUyeOxMIxFInUHOAx8VMmGmxFNPGpaBmeB.m")
                        .field("password", "")
                        .field("backend_roles", configJsonArray("admin", "role_a"))
                        .endObject()
                ),
                isBadRequest()
            );
            assertThat(
                client.putJson(
                    apiPath("user1"),
                    (builder, params) -> builder.startObject()
                        .field("hash", "$2a$12$n5nubfWATfQjSYHiWtUyeOxMIxFInUHOAx8VMmGmxFNPGpaBmeB.m")
                        .field("password", randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                        .field("backend_roles", configJsonArray("admin", "role_a"))
                        .endObject()
                ),
                isOk()
            );
            assertThat(
                client.putJson(
                    apiPath("user2"),
                    (builder, params) -> builder.startObject()
                        .field("hash", "$2a$12$n5nubfWATfQjSYHiWtUyeOxMIxFInUHOAx8VMmGmxFNPGpaBmeB.m")
                        .field("password", randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                        .endObject()
                ),
                isCreated()
            );
            assertThat(
                client.putJson(
                    apiPath("user2"),
                    (builder, params) -> builder.startObject()
                        .field("password", "")
                        .field("backend_roles", configJsonArray("admin", "role_b"))
                        .endObject()
                ),
                isBadRequest()
            );
            assertThat(
                client.putJson(
                    apiPath("user2"),
                    (builder, params) -> builder.startObject()
                        .field("password", randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                        .field("backend_roles", configJsonArray("admin", "role_b"))
                        .endObject()
                ),
                isOk()
            );
        }
    }

    @Test
    public void securityRoles() throws Exception {
        final var userWithSecurityRoles = randomAsciiAlphanumOfLength(15);
        final var userWithSecurityRolesPassword = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(
                client.patch(apiPath(), patch(addOp(userWithSecurityRoles, internalUser(userWithSecurityRolesPassword, null, null, null)))),
                isOk()
            );
        }

        try (TestRestClient client = localCluster.getRestClient(userWithSecurityRoles, userWithSecurityRolesPassword)) {
            assertThat(client.get(apiPath()), isForbidden());
        }

        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(
                client.patch(
                    apiPath(),
                    patch(
                        replaceOp(
                            userWithSecurityRoles,
                            internalUser(
                                userWithSecurityRolesPassword,
                                null,
                                null,
                                (builder, params) -> builder.startArray().value("user_admin__all_access").endArray()
                            )
                        )
                    )
                ),
                isOk()
            );
        }

        try (TestRestClient client = localCluster.getRestClient(userWithSecurityRoles, userWithSecurityRolesPassword)) {
            assertThat(client.get(apiPath()), isOk());
        }

        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            impossibleToSetHiddenRoleIsNotAllowed(userWithSecurityRoles, client);
            settingOfUnknownRoleIsNotAllowed(userWithSecurityRoles, client);
        }

        try (TestRestClient client = localCluster.getAdminCertRestClient()) {
            settingOfUnknownRoleIsNotAllowed(userWithSecurityRoles, client);
            canAssignedHiddenRole(client);
        }

        try (TestRestClient client = localCluster.getRestClient(REST_ADMIN_USER)) {
            settingOfUnknownRoleIsNotAllowed(userWithSecurityRoles, client);
            canAssignedHiddenRole(client);
        }

        try (TestRestClient client = localCluster.getRestClient(REST_API_ADMIN_INTERNAL_USERS_ONLY, DEFAULT_PASSWORD)) {
            settingOfUnknownRoleIsNotAllowed(userWithSecurityRoles, client);
            canAssignedHiddenRole(client);
        }
    }

    void impossibleToSetHiddenRoleIsNotAllowed(final String predefinedUserName, final TestRestClient client) throws Exception {
        // put
        assertThat(
            client.putJson(
                apiPath(randomAsciiAlphanumOfLength(10)),
                internalUser(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH), null, null, configJsonArray(HIDDEN_ROLE))
            ),
            isNotFound().withAttribute("/message", "Resource 'hidden-role' is not available.")
        );
        // patch
        assertThat(
            client.patch(
                apiPath(),
                patch(
                    addOp(
                        randomAsciiAlphanumOfLength(10),
                        internalUser(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH), null, null, configJsonArray(HIDDEN_ROLE))
                    )
                )
            ),
            isNotFound()
        );
        // TODO related to issue #4426
        assertThat(
            client.patch(apiPath(predefinedUserName), patch(addOp("opendistro_security_roles", configJsonArray(HIDDEN_ROLE)))),
            isNotFound()
        );
    }

    void canAssignedHiddenRole(final TestRestClient client) throws Exception {
        final var userNamePut = randomAsciiAlphanumOfLength(4);
        assertThat(
            client.putJson(
                apiPath(userNamePut),
                internalUser(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH), null, null, configJsonArray(HIDDEN_ROLE))
            ),
            isCreated()
        );
    }

    void settingOfUnknownRoleIsNotAllowed(final String predefinedUserName, final TestRestClient client) throws Exception {
        assertThat(
            client.putJson(
                apiPath(randomAsciiAlphanumOfLength(10)),
                internalUser(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH), null, null, configJsonArray("unknown-role"))
            ),
            isNotFound().withAttribute("/message", "role 'unknown-role' not found.")
        );
        assertThat(
            client.patch(
                apiPath(),
                patch(
                    addOp(
                        randomAsciiAlphanumOfLength(4),
                        internalUser(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH), null, null, configJsonArray("unknown-role"))
                    )
                )
            ),
            isNotFound()
        );
        assertThat(
            client.patch(apiPath(predefinedUserName), patch(addOp("opendistro_security_roles", configJsonArray("unknown-role")))),
            isNotFound()
        );
    }

    @Test
    public void parallelPutRequests() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            final var userName = randomAsciiAlphanumOfLength(10);
            final var httpResponses = new HttpResponse[10];

            try (final var executorService = Executors.newFixedThreadPool(httpResponses.length)) {
                final var futures = new ArrayList<Future<HttpResponse>>(httpResponses.length);
                for (int i = 0; i < httpResponses.length; i++) {
                    futures.add(
                        executorService.submit(
                            () -> client.putJson(
                                apiPath(userName),
                                (builder, params) -> builder.startObject()
                                    .field("password", randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                                    .endObject()
                            )
                        )
                    );
                }
                for (int i = 0; i < httpResponses.length; i++) {
                    httpResponses[i] = futures.get(i).get();
                }
            }
            boolean created = false;
            for (HttpResponse response : httpResponses) {
                int sc = response.getStatusCode();
                switch (sc) {
                    case HttpStatus.SC_CREATED:
                        Assert.assertFalse(created);
                        created = true;
                        break;
                    case HttpStatus.SC_OK:
                        break;
                    default:
                        assertThat(sc, is(HttpStatus.SC_CONFLICT));
                        break;
                }
            }
        }
    }

    @Test
    public void restrictedUsernameContents() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            {
                for (final var restrictedTerm : RESTRICTED_FROM_USERNAME) {
                    for (final var username : List.of(
                        randomAsciiAlphanumOfLength(2) + restrictedTerm + randomAsciiAlphanumOfLength(3),
                        URLEncoder.encode(randomAsciiAlphanumOfLength(4) + ":" + randomAsciiAlphanumOfLength(3), StandardCharsets.UTF_8)
                    )) {
                        assertThat(
                            client.putJson(
                                apiPath(username),
                                internalUserWithPassword(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                            ),
                            isBadRequest("/message", restrictedTerm)
                        );
                        assertThat(
                            client.patch(
                                apiPath(),
                                patch(addOp(username, internalUserWithPassword(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))))
                            ),
                            isBadRequest("/message", restrictedTerm)
                        );
                    }
                }
            }
        }
    }

    @Test
    public void usernamesThatArePatternsInRoleMappingsAreRejected() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            // '*' and '?' are wildcards, and a name starting and ending with '/' is a regular expression, in a role mapping "users" entry.
            for (final var username : List.of("ab*cd", "ab?cd", "/abc/", "//", "/", "ab%2Acd")) {
                assertThat(
                    client.putJson(
                        apiPath(URLEncoder.encode(username, StandardCharsets.UTF_8)),
                        internalUserWithPassword(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                    ),
                    isBadRequest("/message", "must not contain")
                );
                assertThat(
                    // In a JSON Patch path, '/' inside a key is written '~1'.
                    client.patch(
                        apiPath(),
                        patch(
                            addOp(
                                username.replace("/", "~1"),
                                internalUserWithPassword(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))
                            )
                        )
                    ),
                    isBadRequest("/message", "must not contain")
                );
            }
        }
    }

    @Test
    public void serviceUsers() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            // Add enabled service account then get it
            // TODO related to issue #4426 add default behave when enabled is true
            final var happyServiceLiveUserName = randomAsciiAlphanumOfLength(10);
            assertThat(client.putJson(apiPath(happyServiceLiveUserName), serviceUser(true)), isCreated());
            final var serviceLiveResponse = client.get(apiPath(happyServiceLiveUserName));
            assertThat(serviceLiveResponse, isOk());
            assertThat(
                serviceLiveResponse.getBody(),
                serviceLiveResponse.getBooleanFromJsonBody("/" + happyServiceLiveUserName + "/attributes/service")
            );
            assertThat(
                serviceLiveResponse.getBody(),
                serviceLiveResponse.getBooleanFromJsonBody("/" + happyServiceLiveUserName + "/attributes/enabled")
            );

            // Add disabled service account
            final var happyServiceDeadUserName = randomAsciiAlphanumOfLength(10);
            assertThat(client.putJson(apiPath(happyServiceDeadUserName), serviceUser(false)), isCreated());
            final var serviceDeadResponse = client.get(apiPath(happyServiceDeadUserName));
            assertThat(serviceDeadResponse, isOk());
            assertThat(
                serviceDeadResponse.getBody(),
                serviceDeadResponse.getBooleanFromJsonBody("/" + happyServiceDeadUserName + "/attributes/service")
            );
            assertThat(
                serviceDeadResponse.getBody(),
                not(serviceDeadResponse.getBooleanFromJsonBody("/" + happyServiceDeadUserName + "/attributes/enabled"))
            );
            // Add service account with password -- Should Fail
            assertThat(
                client.putJson(apiPath(randomAsciiAlphanumOfLength(10)), serviceUserWithPassword(true, randomAsciiAlphanumOfLength(10))),
                isBadRequest()
            );
            // Add service with hash -- should fail
            assertThat(
                client.putJson(
                    apiPath(randomAsciiAlphanumOfLength(10)),
                    serviceUserWithHash(true, passwordHasher.hash(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH).toCharArray()))
                ),
                isBadRequest()
            );
            // Add Service account with password & Hash -- should fail
            final var password = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
            assertThat(
                client.putJson(
                    apiPath(randomAsciiAlphanumOfLength(10)),
                    serviceUser(true, password, passwordHasher.hash(password.toCharArray()))
                ),
                isBadRequest()
            );
        }
    }

    @Test
    public void patchCannotSetPasswordOrHashOfServiceAccount() throws Exception {
        final var serviceUserName = randomAsciiAlphanumOfLength(10);
        final var password = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.putJson(apiPath(serviceUserName), serviceUser(true)), isCreated());
            assertThat(
                client.patch(apiPath(serviceUserName), patch(addOp("password", password))),
                isBadRequest().withAttribute("/message", SERVICE_ACCOUNT_PASSWORD_MESSAGE + serviceUserName)
            );
            assertThat(
                client.patch(apiPath(serviceUserName), patch(replaceOp("hash", passwordHasher.hash(password.toCharArray())))),
                isBadRequest().withAttribute("/message", SERVICE_ACCOUNT_HASH_MESSAGE + serviceUserName)
            );
        }
        assertCannotLogIn(serviceUserName, password);
    }

    @Test
    public void bulkPatchCannotSetPasswordOrHashOfServiceAccount() throws Exception {
        final var serviceUserName = randomAsciiAlphanumOfLength(10);
        final var newServiceUserName = randomAsciiAlphanumOfLength(10);
        final var password = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.putJson(apiPath(serviceUserName), serviceUser(true)), isCreated());
            assertThat(
                client.patch(apiPath(), patch(addOp(serviceUserName + "/password", password))),
                isBadRequest().withAttribute("/message", SERVICE_ACCOUNT_PASSWORD_MESSAGE + serviceUserName)
            );
            assertThat(
                client.patch(apiPath(), patch(replaceOp(serviceUserName + "/hash", passwordHasher.hash(password.toCharArray())))),
                isBadRequest().withAttribute("/message", SERVICE_ACCOUNT_HASH_MESSAGE + serviceUserName)
            );
            assertThat(
                client.patch(apiPath(), patch(addOp(newServiceUserName, serviceUserWithPassword(true, password)))),
                isBadRequest().withAttribute("/message", SERVICE_ACCOUNT_PASSWORD_MESSAGE + newServiceUserName)
            );
            assertThat(client.get(apiPath(newServiceUserName)), isNotFound());
            assertThat(
                client.patch(
                    apiPath(),
                    patch(addOp(newServiceUserName, serviceUserWithHash(true, passwordHasher.hash(password.toCharArray()))))
                ),
                isBadRequest().withAttribute("/message", SERVICE_ACCOUNT_HASH_MESSAGE + newServiceUserName)
            );
            assertThat(client.get(apiPath(newServiceUserName)), isNotFound());
        }
        assertCannotLogIn(serviceUserName, password);
    }

    @Test
    public void patchThatMakesUserAServiceAccountCannotSetItsHash() throws Exception {
        final var userName = randomAsciiAlphanumOfLength(10);
        final var password = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        final var newPassword = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.putJson(apiPath(userName), internalUserWithPassword(password)), isCreated());
            assertThat(
                client.patch(
                    apiPath(userName),
                    patch(addOp("attributes", SERVICE_ATTRIBUTES), replaceOp("hash", passwordHasher.hash(newPassword.toCharArray())))
                ),
                isBadRequest().withAttribute("/message", SERVICE_ACCOUNT_HASH_MESSAGE + userName)
            );
        }
        assertCanLogIn(userName, password);
        assertCannotLogIn(userName, newPassword);
    }

    @Test
    public void patchThatMakesUserAServiceAccountReplacesItsHash() throws Exception {
        final var userName = randomAsciiAlphanumOfLength(10);
        final var bulkUserName = randomAsciiAlphanumOfLength(10);
        final var password = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.putJson(apiPath(userName), internalUserWithPassword(password)), isCreated());
            assertThat(client.putJson(apiPath(bulkUserName), internalUserWithPassword(password)), isCreated());
            assertCanLogIn(userName, password);
            assertCanLogIn(bulkUserName, password);

            assertThat(client.patch(apiPath(userName), patch(addOp("attributes", SERVICE_ATTRIBUTES))), isOk());
            assertThat(client.patch(apiPath(), patch(addOp(bulkUserName + "/attributes", SERVICE_ATTRIBUTES))), isOk());
            final var response = client.get(apiPath(userName));
            assertThat(response, isOk());
            assertThat(response.getBody(), response.getBooleanFromJsonBody("/" + userName + "/attributes/service"));
        }
        assertCannotLogIn(userName, password);
        assertCannotLogIn(bulkUserName, password);
    }

    @Test
    public void patchCanStillChangePasswordOfInternalUserAndOtherFieldsOfServiceAccount() throws Exception {
        final var userName = randomAsciiAlphanumOfLength(10);
        final var bulkUserName = randomAsciiAlphanumOfLength(10);
        final var newPassword = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(
                client.putJson(apiPath(userName), internalUserWithPassword(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))),
                isCreated()
            );
            assertThat(
                client.putJson(apiPath(bulkUserName), internalUserWithPassword(randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH))),
                isCreated()
            );
            assertThat(client.patch(apiPath(userName), patch(addOp("password", newPassword))), isOk());
            assertThat(client.patch(apiPath(), patch(addOp(bulkUserName + "/password", newPassword))), isOk());
            // The service account in the test configuration has a known password; a PATCH that keeps its hash must not change it.
            assertThat(client.patch(apiPath(SERVICE_ACCOUNT_USER), patch(addOp("backend_roles", configJsonArray("service_role")))), isOk());
            assertThat(client.patch(apiPath(), patch(addOp(SERVICE_ACCOUNT_USER + "/description", "service account"))), isOk());
        }
        assertCanLogIn(userName, newPassword);
        assertCanLogIn(bulkUserName, newPassword);
        assertCanLogIn(SERVICE_ACCOUNT_USER, DEFAULT_PASSWORD);
    }

    @Test
    public void bulkPatchAddsServiceAccountWithGeneratedHash() throws Exception {
        final var newServiceUserName = randomAsciiAlphanumOfLength(10);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.patch(apiPath(), patch(addOp(newServiceUserName, serviceUser(true)))), isOk());
            final var response = client.get(apiPath(newServiceUserName));
            assertThat(response, isOk());
            assertThat(response.getBody(), response.getBooleanFromJsonBody("/" + newServiceUserName + "/attributes/service"));
            // A later PATCH that keeps the hash needs a stored hash, so it shows that one was generated.
            assertThat(client.patch(apiPath(newServiceUserName), patch(addOp("description", "service account"))), isOk());
        }
    }

    @Test
    public void patchThatTurnsServiceAccountIntoUserAllowsPassword() throws Exception {
        final var userName = randomAsciiAlphanumOfLength(10);
        final var twoStepUserName = randomAsciiAlphanumOfLength(10);
        final var password = randomAsciiAlphanumOfLength(FIPS_MIN_PASSWORD_LENGTH);
        final ToXContentObject userAttributes = (builder, params) -> builder.startObject().field("service", "false").endObject();
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.putJson(apiPath(userName), serviceUser(true)), isCreated());
            assertThat(client.putJson(apiPath(twoStepUserName), serviceUser(true)), isCreated());

            assertThat(
                client.patch(apiPath(userName), patch(replaceOp("attributes", userAttributes), addOp("password", password))),
                isOk()
            );

            assertThat(client.patch(apiPath(twoStepUserName), patch(replaceOp("attributes", userAttributes))), isOk());
            assertThat(client.patch(apiPath(twoStepUserName), patch(addOp("password", password))), isOk());
        }
        assertCanLogIn(userName, password);
        assertCanLogIn(twoStepUserName, password);
    }

    private void assertCanLogIn(final String userName, final String password) {
        try (TestRestClient client = localCluster.getRestClient(userName, password)) {
            assertThat(client.getAuthInfo(), isOk());
        }
    }

    private void assertCannotLogIn(final String userName, final String password) {
        try (TestRestClient client = localCluster.getRestClient(userName, password)) {
            assertThat(client.getAuthInfo(), isUnauthorized());
        }
    }

    @Test
    public void bulkPatchChangingHashDoesNotRevalidateUnchangedBackendRoles() throws Exception {
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            // Bulk PATCH only the hash on a user with legacy empty-string backend_roles —
            // should succeed without revalidating the unchanged backend_roles
            assertThat(
                client.patch(
                    apiPath(),
                    patch(
                        replaceOp(LEGACY_EMPTY_BACKEND_ROLES_USER + "/hash", "$2a$12$n5nubfWATfQjSYHiWtUyeOxMIxFInUHOAx8VMmGmxFNPGpaBmeB.m")
                    )
                ),
                isOk()
            );
            // Bulk PATCH that changes backend_roles with blank values — should still be rejected
            assertThat(
                client.patch(
                    apiPath(),
                    patch(replaceOp(LEGACY_EMPTY_BACKEND_ROLES_USER + "/backend_roles", configJsonArray("", "new_role")))
                ),
                isBadRequest()
            );
        }
    }

    protected String randomAsciiAlphanumOfLength(int length) {
        final var characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        final var random = new Random();
        final var sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            final var randomIndex = random.nextInt(characters.length());
            sb.append(characters.charAt(randomIndex));
        }
        return sb.toString();
    }
}
