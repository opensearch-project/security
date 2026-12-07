/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.privileges.int_tests;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.action.ActionType;
import org.opensearch.action.IndicesRequest;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.IndexScopedSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsFilter;
import org.opensearch.common.xcontent.StatusToXContentObject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.Strings;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.MediaTypeRegistry;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.security.IndexReadAccessPolicy;
import org.opensearch.index.security.ReadAccessPolicyService;
import org.opensearch.indices.IndicesService;
import org.opensearch.plugins.ActionPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.rest.BaseRestHandler;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.action.RestToXContentListener;
import org.opensearch.tasks.Task;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.data.TestIndex;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.node.NodeClient;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.opensearch.rest.RestRequest.Method.GET;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;

/**
 * This test mocks a plugin which consumes the information from ReadAccessPolicyService.
 *
 * Thus, it verifies from a consumer point of view that the security plugin correctly implements the contract
 * defined by ReadAccessPolicyProvider.
 */
public class ReadAccessPolicyServiceIntTests {
    private static final String ACTION_NAME = "indices:data/read/mock_read_access/get";
    private static final TestIndex RESTRICTED_INDEX = TestIndex.name("policy_restricted").build();
    private static final TestIndex UNRESTRICTED_INDEX = TestIndex.name("policy_unrestricted").build();

    private static final TestSecurityConfig.User LIMITED_USER = new TestSecurityConfig.User("limited_user").roles(
        new TestSecurityConfig.Role("read_with_dls").indexPermissions(ACTION_NAME)
            .dls(QueryBuilders.termQuery("tenant", "blue"))
            .fls("category")
            .on(RESTRICTED_INDEX.name())
            .indexPermissions(ACTION_NAME)
            .on(UNRESTRICTED_INDEX.name())
    );
    private static final TestSecurityConfig.User MASKING_USER = new TestSecurityConfig.User("masking_user").roles(
        new TestSecurityConfig.Role("read_with_masking").indexPermissions(ACTION_NAME)
            .maskedFields("category")
            .on(RESTRICTED_INDEX.name())
            .indexPermissions(ACTION_NAME)
            .on(UNRESTRICTED_INDEX.name())
    );
    private static final TestSecurityConfig.User UNRESTRICTED_USER = new TestSecurityConfig.User("unrestricted_user").roles(
        new TestSecurityConfig.Role("read_without_dls").indexPermissions(ACTION_NAME).on(RESTRICTED_INDEX.name(), UNRESTRICTED_INDEX.name())
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().singleNode()
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(LIMITED_USER, MASKING_USER, UNRESTRICTED_USER)
        .indices(RESTRICTED_INDEX, UNRESTRICTED_INDEX)
        .plugin(MockReadAccessPlugin.class)
        .build();

    @Test
    public void providesEffectiveDocumentLevelPolicy() {
        try (TestRestClient client = cluster.getRestClient(LIMITED_USER)) {
            TestRestClient.HttpResponse response = client.get(
                "_mock/read_access/" + RESTRICTED_INDEX.name() + "," + UNRESTRICTED_INDEX.name()
            );

            assertThat(response, isOk());
            assertThat(response.getTextFromJsonBody("/has_restrictions"), is("true"));
            assertThat(response.getTextFromJsonBody("/restrictions/" + RESTRICTED_INDEX.name()), containsString("tenant"));
            assertThat(response.getTextFromJsonBody("/restrictions/" + RESTRICTED_INDEX.name()), containsString("blue"));
            assertThat(response.bodyAsJsonNode().get("restrictions").has(UNRESTRICTED_INDEX.name()), is(false));
        }
    }

    @Test
    public void providesUnrestrictedDocumentLevelPolicyWithoutDls() {
        try (TestRestClient client = cluster.getRestClient(UNRESTRICTED_USER)) {
            TestRestClient.HttpResponse response = client.get(
                "_mock/read_access/" + RESTRICTED_INDEX.name() + "," + UNRESTRICTED_INDEX.name()
            );

            assertThat(response, isOk());
            assertThat(response.getTextFromJsonBody("/has_restrictions"), is("false"));
            assertThat(response.bodyAsJsonNode().get("restrictions").isEmpty(), is(true));
        }
    }

    @Test
    public void providesEffectiveFieldLevelPolicy() {
        try (TestRestClient client = cluster.getRestClient(LIMITED_USER)) {
            TestRestClient.HttpResponse response = client.get(
                "_mock/read_access/" + RESTRICTED_INDEX.name() + "," + UNRESTRICTED_INDEX.name()
            );

            assertThat(response, isOk());
            assertThat(response.getTextFromJsonBody("/visible_fields/" + RESTRICTED_INDEX.name() + "/0"), is("category"));
            assertThat(response.bodyAsJsonNode().get("visible_fields").get(RESTRICTED_INDEX.name()).size(), is(1));
            assertThat(response.bodyAsJsonNode().get("visible_fields").get(UNRESTRICTED_INDEX.name()).size(), is(2));
            assertThat(response.bodyAsJsonNode().get("field_level").get(RESTRICTED_INDEX.name()).toString(), is("[\"category\"]"));
            assertThat(response.bodyAsJsonNode().get("field_level").get(UNRESTRICTED_INDEX.name()).size(), is(2));
        }
    }

    @Test
    public void providesEffectiveFieldMasking() {
        try (TestRestClient client = cluster.getRestClient(MASKING_USER)) {
            TestRestClient.HttpResponse response = client.get(
                "_mock/read_access/" + RESTRICTED_INDEX.name() + "," + UNRESTRICTED_INDEX.name()
            );

            assertThat(response, isOk());
            assertThat(response.bodyAsJsonNode().get("masked_fields").get(RESTRICTED_INDEX.name()).toString(), is("[\"category\"]"));
            assertThat(response.bodyAsJsonNode().get("masked_fields").get(UNRESTRICTED_INDEX.name()).size(), is(0));
            assertThat(response.bodyAsJsonNode().get("field_level").get(RESTRICTED_INDEX.name()).size(), is(2));
        }
    }

    public static class MockReadAccessPlugin extends Plugin implements ActionPlugin {
        @Override
        public List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> getActions() {
            return List.of(new ActionHandler<>(MockReadAccessAction.INSTANCE, TransportMockReadAccessAction.class));
        }

        @Override
        public List<RestHandler> getRestHandlers(
            Settings settings,
            RestController restController,
            ClusterSettings clusterSettings,
            IndexScopedSettings indexScopedSettings,
            SettingsFilter settingsFilter,
            IndexNameExpressionResolver indexNameExpressionResolver,
            Supplier<DiscoveryNodes> nodesInCluster
        ) {
            return List.of(new MockReadAccessRestHandler());
        }
    }

    public static class MockReadAccessAction extends ActionType<MockReadAccessResponse> {
        private static final MockReadAccessAction INSTANCE = new MockReadAccessAction();

        private MockReadAccessAction() {
            super(ACTION_NAME, MockReadAccessResponse::new);
        }
    }

    public static class MockReadAccessRequest extends ActionRequest implements IndicesRequest.Replaceable {
        private String[] indices;

        public MockReadAccessRequest(String... indices) {
            this.indices = indices;
        }

        public MockReadAccessRequest(StreamInput in) throws IOException {
            super(in);
            indices = in.readStringArray();
        }

        @Override
        public String[] indices() {
            return indices;
        }

        @Override
        public MockReadAccessRequest indices(String... indices) {
            this.indices = indices;
            return this;
        }

        @Override
        public IndicesOptions indicesOptions() {
            return IndicesOptions.strictExpandOpen();
        }

        @Override
        public ActionRequestValidationException validate() {
            return null;
        }

        @Override
        public void writeTo(StreamOutput out) throws IOException {
            super.writeTo(out);
            out.writeStringArray(indices);
        }
    }

    public static class MockReadAccessResponse extends ActionResponse implements StatusToXContentObject {
        private final Map<String, String> restrictions;
        private final Map<String, List<String>> visibleFields;
        private final Map<String, List<String>> fieldLevel;
        private final Map<String, List<String>> maskedFields;

        public MockReadAccessResponse(
            Map<String, String> restrictions,
            Map<String, List<String>> visibleFields,
            Map<String, List<String>> fieldLevel,
            Map<String, List<String>> maskedFields
        ) {
            this.restrictions = Map.copyOf(restrictions);
            this.visibleFields = Map.copyOf(visibleFields);
            this.fieldLevel = Map.copyOf(fieldLevel);
            this.maskedFields = Map.copyOf(maskedFields);
        }

        public MockReadAccessResponse(StreamInput in) throws IOException {
            super(in);
            restrictions = in.readMap(StreamInput::readString, StreamInput::readString);
            visibleFields = in.readMap(StreamInput::readString, StreamInput::readStringList);
            fieldLevel = in.readMap(StreamInput::readString, StreamInput::readStringList);
            maskedFields = in.readMap(StreamInput::readString, StreamInput::readStringList);
        }

        @Override
        public void writeTo(StreamOutput out) throws IOException {
            out.writeMap(restrictions, StreamOutput::writeString, StreamOutput::writeString);
            out.writeMap(visibleFields, StreamOutput::writeString, StreamOutput::writeStringCollection);
            out.writeMap(fieldLevel, StreamOutput::writeString, StreamOutput::writeStringCollection);
            out.writeMap(maskedFields, StreamOutput::writeString, StreamOutput::writeStringCollection);
        }

        @Override
        public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
            builder.startObject();
            builder.field("has_restrictions", restrictions.isEmpty() == false);
            builder.field("restrictions", restrictions);
            builder.field("visible_fields", visibleFields);
            builder.field("field_level", fieldLevel);
            builder.field("masked_fields", maskedFields);
            return builder.endObject();
        }

        @Override
        public RestStatus status() {
            return RestStatus.OK;
        }
    }

    public static class TransportMockReadAccessAction extends HandledTransportAction<MockReadAccessRequest, MockReadAccessResponse> {
        private final ReadAccessPolicyService readAccessPolicyService;
        private final IndicesService indicesService;

        @Inject
        public TransportMockReadAccessAction(
            TransportService transportService,
            ActionFilters actionFilters,
            ReadAccessPolicyService readAccessPolicyService,
            IndicesService indicesService
        ) {
            super(ACTION_NAME, transportService, actionFilters, MockReadAccessRequest::new);
            this.readAccessPolicyService = readAccessPolicyService;
            this.indicesService = indicesService;
        }

        @Override
        protected void doExecute(Task task, MockReadAccessRequest request, ActionListener<MockReadAccessResponse> listener) {
            IndexReadAccessPolicy.DocumentLevel policy = readAccessPolicyService.getDocumentLevelReadAccessPolicy(
                List.of(request.indices())
            );
            Map<String, String> restrictions = policy.coveredConcreteIndices()
                .stream()
                .filter(index -> policy.ruleForIndex(index).hasRestrictions())
                .collect(
                    Collectors.toMap(index -> index, index -> Strings.toString(MediaTypeRegistry.JSON, policy.ruleForIndex(index).query()))
                );
            Map<String, List<String>> visibleFields = List.of(request.indices())
                .stream()
                .collect(
                    Collectors.toMap(
                        index -> index,
                        index -> List.of("tenant", "category").stream().filter(indicesService.getFieldFilter().apply(index)).toList()
                    )
                );
            IndexReadAccessPolicy.FieldLevel fieldLevelPolicy = readAccessPolicyService.getFieldLevelReadAccessPolicy(
                List.of(request.indices())
            );
            Map<String, List<String>> fieldLevel = List.of(request.indices())
                .stream()
                .collect(
                    Collectors.toMap(
                        index -> index,
                        index -> List.of("tenant", "category")
                            .stream()
                            .filter(field -> fieldLevelPolicy.ruleForIndex(index).isFieldAllowed(field))
                            .toList()
                    )
                );
            IndexReadAccessPolicy.FieldValueTransformations transformations = readAccessPolicyService.getFieldValueTransformationPolicy(
                List.of(request.indices())
            );
            Map<String, List<String>> maskedFields = List.of(request.indices())
                .stream()
                .collect(
                    Collectors.toMap(
                        index -> index,
                        index -> List.of("tenant", "category")
                            .stream()
                            .filter(field -> transformations.ruleForIndex(index).resolve(field).isPresent())
                            .toList()
                    )
                );
            listener.onResponse(new MockReadAccessResponse(restrictions, visibleFields, fieldLevel, maskedFields));
        }
    }

    public static class MockReadAccessRestHandler extends BaseRestHandler {
        @Override
        public String getName() {
            return "mock_read_access";
        }

        @Override
        public List<Route> routes() {
            return List.of(new Route(GET, "/_mock/read_access/{indices}"));
        }

        @Override
        protected RestChannelConsumer prepareRequest(RestRequest request, NodeClient client) {
            MockReadAccessRequest mockRequest = new MockReadAccessRequest(request.param("indices").split(","));
            return channel -> client.execute(MockReadAccessAction.INSTANCE, mockRequest, new RestToXContentListener<>(channel));
        }
    }
}
