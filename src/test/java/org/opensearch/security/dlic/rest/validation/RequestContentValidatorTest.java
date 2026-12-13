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

package org.opensearch.security.dlic.rest.validation;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.http.HttpChannel;
import org.opensearch.http.HttpRequest;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.DataType;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.FieldConfiguration;
import org.opensearch.security.support.ConfigConstants;

import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.NullNode;
import tools.jackson.databind.node.ObjectNode;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.when;

@RunWith(MockitoJUnitRunner.class)
public class RequestContentValidatorTest {

    @Mock
    private HttpRequest httpRequest;

    @Mock
    private NamedXContentRegistry xContentRegistry;

    @Mock
    private HttpChannel httpChannel;

    private RestRequest request;

    @Before
    public void setUpRequest() {
        when(httpRequest.uri()).thenReturn("");
        when(httpRequest.content()).thenReturn(new BytesArray(new byte[1]));
        when(httpRequest.getHeaders()).thenReturn(
                Collections.singletonMap("Content-Type", Collections.singletonList("application/json"))
        );
        request = RestRequest.request(xContentRegistry, httpRequest, httpChannel);
    }

    @Test
    public void testParseRequestContent() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Collections.emptyMap();
            }
        });
        when(httpRequest.content()).thenReturn(new BytesArray("{`a`: `b`}"));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.BODY_NOT_PARSEABLE);
    }

    @Test
    public void testValidateContentSize() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Collections.emptyMap();
            }
        });
        when(httpRequest.content()).thenReturn(new BytesArray(""));
        ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.PAYLOAD_MANDATORY);

        when(httpRequest.content()).thenReturn(new BytesArray("{}"));
        validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.PAYLOAD_MANDATORY);
    }

    @Test
    public void testValidateDataTypes() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return ImmutableMap.of(
                    "a",
                    FieldConfiguration.of(DataType.STRING),
                    "b",
                    FieldConfiguration.of(DataType.OBJECT),
                    "c",
                    FieldConfiguration.of(DataType.ARRAY),
                    "d",
                    FieldConfiguration.of(DataType.INTEGER)
                );
            }
        });

        final JsonNode payload = DefaultObjectMapper.objectMapper()
            .createObjectNode()
            .put("a", 1)
            .put("b", "[]")
            .put("c", "{}")
            .put("d", "1");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);

        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertFalse(validationResult.isValid());
        assertErrorMessage(errorMessage, RequestContentValidator.ValidationError.WRONG_DATATYPE);

        assertThat(errorMessage.get("a").asText(), is("String expected"));
        assertThat(errorMessage.get("b").asText(), is("Object expected"));
        assertThat(errorMessage.get("c").asText(), is("Array expected"));
        assertThat(errorMessage.get("d").asText(), is("Integer expected"));
    }

    @Test
    public void testValidateIntegerField() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("integer", FieldConfiguration.of(DataType.INTEGER, (name, value) -> {
                    if (((JsonNode) value).asInt() < 1) {
                        throw new IllegalArgumentException("must be positive");
                    }
                }));
            }
        });

        when(httpRequest.content()).thenReturn(new BytesArray("{\"integer\":0}"));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());

        assertFalse(validationResult.isValid());
        assertErrorMessage(errorMessage, RequestContentValidator.ValidationError.WRONG_DATATYPE);
        assertThat(errorMessage.get("integer").asText(), is("must be positive"));
    }

    @Test
    public void testValidateJsonKeys() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Set<String> mandatoryKeys() {
                return Set.of("a");
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.STRING), "b", FieldConfiguration.of(DataType.STRING));
            }
        });

        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("c", "aaa").put("d", "aaa");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertErrorMessage(errorMessage, RequestContentValidator.ValidationError.INVALID_CONFIGURATION);

        assertThat(errorMessage.get("invalid_keys").toString(), is("{\"keys\":\"c,d\"}"));
        assertThat(errorMessage.get("missing_mandatory_keys").toString(), is("{\"keys\":\"a\"}"));
    }

    @Test
    public void testNullValuesInArray() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Set<String> mandatoryKeys() {
                return ImmutableSet.of("a");
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return ImmutableMap.of("a", FieldConfiguration.of(DataType.ARRAY));
            }
        });
        final ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode().putObject("a");
        payload.putArray("a").add(NullNode.getInstance()).add("b").add("c");
        when(request.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.NULL_ARRAY_ELEMENT);
    }

    @Test
    public void testBlankValuesInArray() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.ARRAY));
            }
        });
        final ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode();
        payload.putArray("a").add("  ").add("b");
        when(request.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.NULL_ARRAY_ELEMENT);
    }

    @Test
    public void testMandatoryOrKeys() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Set<String> mandatoryOrKeys() {
                return Set.of("a", "b");
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.STRING), "b", FieldConfiguration.of(DataType.STRING));
            }
        });
        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("a", "value");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertTrue(validationResult.isValid());
    }

    @Test
    public void testMandatoryOrKeysMissing() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Set<String> mandatoryOrKeys() {
                return Set.of("a", "b");
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of(
                    "a",
                    FieldConfiguration.of(DataType.STRING),
                    "b",
                    FieldConfiguration.of(DataType.STRING),
                    "c",
                    FieldConfiguration.of(DataType.STRING)
                );
            }
        });
        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("c", "value");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertThat(errorMessage.get("specify_one_of").get("keys").asText(), is("a,b"));
    }

    @Test
    public void testFieldConfigurationWithMaxLength() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.STRING, 5));
            }
        });
        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("a", "toolong");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertThat(errorMessage.get("a").asText(), is("a length [7] exceeds max [5]"));
    }

    @Test
    public void testFieldConfigurationWithCustomValidator() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.STRING, (fieldName, value) -> {
                    if (value instanceof String && ((String) value).contains("bad")) {
                        throw new IllegalArgumentException("Value contains 'bad'");
                    }
                }));
            }
        });
        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("a", "bad_value");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertThat(errorMessage.get("a").asText(), is("Value contains 'bad'"));
    }

    @Test
    public void testFieldConfigurationArrayValidator() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.ARRAY, (fieldName, value) -> {
                    if (value instanceof JsonNode && ((JsonNode) value).size() > 2) {
                        throw new IllegalArgumentException("Array too large");
                    }
                }));
            }
        });
        final ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode();
        payload.putArray("a").add("1").add("2").add("3");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertThat(errorMessage.get("a").asText(), is("Array too large"));
    }

    @Test
    public void testFieldConfigurationObjectValidator() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.OBJECT, (fieldName, value) -> {
                    if (value instanceof JsonNode && !((JsonNode) value).has("required")) {
                        throw new IllegalArgumentException("Missing required field");
                    }
                }));
            }
        });
        final ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode();
        payload.putObject("a").put("other", "value");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertThat(errorMessage.get("a").asText(), is("Missing required field"));
    }

    @Test
    public void testValidateWithPatchNoDiff() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.STRING));
            }
        });
        final JsonNode original = DefaultObjectMapper.objectMapper().createObjectNode().put("a", "value");
        final JsonNode patched = DefaultObjectMapper.objectMapper().createObjectNode().put("a", "value");
        final ValidationResult<JsonNode> validationResult = validator.validate(request, patched, original);
        assertFalse(validationResult.isValid());
    }

    @Test
    public void testValidateWithPatchWithDiff() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.STRING));
            }
        });
        final JsonNode original = DefaultObjectMapper.objectMapper().createObjectNode().put("a", "value1");
        final JsonNode patched = DefaultObjectMapper.objectMapper().createObjectNode().put("a", "value2");
        final ValidationResult<JsonNode> validationResult = validator.validate(request, patched, original);
        assertTrue(validationResult.isValid());
    }

    @Test
    public void testPatchSkipsValidationOnUnchangedFieldsWithBlankArrayElements() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("hash", FieldConfiguration.of(DataType.STRING), "backend_roles", FieldConfiguration.of(DataType.ARRAY));
            }
        });
        // Original has a legacy empty-string in backend_roles
        final ObjectNode original = DefaultObjectMapper.objectMapper().createObjectNode();
        original.put("hash", "oldhash");
        original.putArray("backend_roles").add("").add("admin");

        // Patch only changes hash, backend_roles stays the same
        final ObjectNode patched = original.deepCopy();
        patched.put("hash", "newhash");

        final ValidationResult<JsonNode> validationResult = validator.validate(request, patched, original);
        assertTrue("PATCH on unrelated field should pass even with legacy blank array elements", validationResult.isValid());
    }

    @Test
    public void testPatchRejectsBlankArrayElementsInChangedField() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("hash", FieldConfiguration.of(DataType.STRING), "backend_roles", FieldConfiguration.of(DataType.ARRAY));
            }
        });
        final ObjectNode original = DefaultObjectMapper.objectMapper().createObjectNode();
        original.put("hash", "oldhash");
        original.putArray("backend_roles").add("admin");

        // Patch introduces a blank element in backend_roles
        final ObjectNode patched = original.deepCopy();
        patched.putArray("backend_roles").add("").add("admin");

        final ValidationResult<JsonNode> validationResult = validator.validate(request, patched, original);
        assertFalse("PATCH that introduces blank array elements should be rejected", validationResult.isValid());
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.NULL_ARRAY_ELEMENT);
    }

    @Test
    public void testNoopValidator() throws Exception {
        final ValidationResult<JsonNode> validationResult = RequestContentValidator.NOOP_VALIDATOR.validate(request);
        assertTrue(validationResult.isValid());
    }

    @Test
    public void testNoopValidatorWithJsonNode() throws Exception {
        final JsonNode jsonNode = DefaultObjectMapper.objectMapper().createObjectNode();
        final ValidationResult<JsonNode> validationResult = RequestContentValidator.NOOP_VALIDATOR.validate(request, jsonNode);
        assertTrue(validationResult.isValid());
    }

    @Test
    public void testValidatePasswordEmptyPassword() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[] { "testuser" };
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("password", FieldConfiguration.of(DataType.STRING));
            }
        });
        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("password", "");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.INVALID_PASSWORD_TOO_SHORT);
    }

    @Test
    public void testNestedNullInArray() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of("a", FieldConfiguration.of(DataType.OBJECT));
            }
        });
        final ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode();
        final ObjectNode nested = payload.putObject("a");
        nested.putArray("inner").add(NullNode.getInstance());
        when(request.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.NULL_ARRAY_ELEMENT);
    }

    @Test
    public void testValidateSafeValueWithWildcard() {
        RequestContentValidator.validateSafeValue("field", "*", 10, true);
    }

    @Test
    public void testValidateSafeValueAcceptsWildcardInPattern() {
        // "*" matches the pattern even when allowWildcard is false, because the pattern allows it
        RequestContentValidator.validateSafeValue("field", "*", 10, false);
    }

    @Test
    public void testPrincipalValidator() {
        RequestContentValidator.principalValidator(false).validate("user", "valid_user-123:role");
    }

    @Test
    public void testPrincipalValidatorWithWildcard() {
        RequestContentValidator.principalValidator(true).validate("user", "*");
    }

    @Test
    public void testPathValidator() {
        RequestContentValidator.PATH_VALIDATOR.validate("path", "valid.path.name");
    }

    @Test
    public void testPathValidatorRejectsWhitespace() {
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.PATH_VALIDATOR.validate("path", "invalid path"));
    }

    @Test
    public void testArraySizeValidatorWithJsonNode() {
        final ObjectNode node = DefaultObjectMapper.objectMapper().createObjectNode();
        node.putArray("arr").add("1").add("2");
        RequestContentValidator.ARRAY_SIZE_VALIDATOR.validate("arr", node.get("arr"));
    }

    @Test
    public void testArraySizeValidatorRejectsLargeArray() {
        final ObjectNode node = DefaultObjectMapper.objectMapper().createObjectNode();
        final var arr = node.putArray("arr");
        for (int i = 0; i <= RequestContentValidator.MAX_ARRAY_SIZE; i++) {
            arr.add(String.valueOf(i));
        }
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.ARRAY_SIZE_VALIDATOR.validate("arr", node.get("arr")));
    }

    @Test
    public void testArraySizeValidatorWithInteger() {
        RequestContentValidator.ARRAY_SIZE_VALIDATOR.validate("count", 100);
    }

    @Test
    public void testArraySizeValidatorRejectsLargeCount() {
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.ARRAY_SIZE_VALIDATOR.validate("count", RequestContentValidator.MAX_ARRAY_SIZE + 1)
        );
    }

    @Test
    public void testArraySizeValidatorFactoryUsesCustomLimit() {
        final RequestContentValidator.FieldValidator validator = RequestContentValidator.arraySizeValidator(2);
        final ObjectNode node = DefaultObjectMapper.objectMapper().createObjectNode();
        node.putArray("arr").add("1").add("2").add("3");
        expectThrows(IllegalArgumentException.class, () -> validator.validate("arr", node.get("arr")));
    }

    @Test
    public void testArrayOfStringsValidatorAcceptsStringArray() {
        final ObjectNode node = DefaultObjectMapper.objectMapper().createObjectNode();
        node.putArray("arr").add("one").add("two");
        RequestContentValidator.ARRAY_OF_STRINGS_VALIDATOR.validate("arr", node.get("arr"));
    }

    @Test
    public void testArrayOfStringsValidatorRejectsNonStringElement() {
        final ObjectNode node = DefaultObjectMapper.objectMapper().createObjectNode();
        node.putArray("arr").add("one").add(2);
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.ARRAY_OF_STRINGS_VALIDATOR.validate("arr", node.get("arr"))
        );
    }

    @Test
    public void testAllowedValuesValidator() {
        final Set<String> allowed = Set.of("read", "write");
        final RequestContentValidator.FieldValidator validator = RequestContentValidator.allowedValuesValidator(allowed);
        validator.validate("action", "read");
    }

    @Test
    public void testAllowedValuesValidatorRejectsInvalid() {
        final Set<String> allowed = Set.of("read", "write");
        final RequestContentValidator.FieldValidator validator = RequestContentValidator.allowedValuesValidator(allowed);
        expectThrows(IllegalArgumentException.class, () -> validator.validate("action", "delete"));
    }

    @Test
    public void testAllowedValuesValidatorWithCustomMessage() {
        final Set<String> allowed = Set.of("read", "write");
        final RequestContentValidator.FieldValidator validator = RequestContentValidator.allowedValuesValidator(allowed, "Custom error");
        expectThrows(IllegalArgumentException.class, () -> validator.validate("action", "delete"));
    }

    @Test
    public void testValidateNonEmptyValuesInAnObjectAcceptsNullNode() throws Exception {
        JsonNode body = DefaultObjectMapper.readTree("{\"field\":null}");
        // Should not throw - null is allowed
        RequestContentValidator.validateNonEmptyValuesInAnObject("field", body.get("field"));
    }

    @Test
    public void testValidatePassword() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Set<String> mandatoryKeys() {
                return ImmutableSet.of("password");
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return ImmutableMap.of("password", FieldConfiguration.of(DataType.STRING));
            }
        });
        ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("password", "a");
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.NO_USERNAME);

        when(httpRequest.uri()).thenReturn("/aaaa?name=a");
        when(request.content()).thenReturn(new BytesArray(payload.toString()));
        validationResult = validator.validate(RestRequest.request(xContentRegistry, httpRequest, httpChannel));
        assertErrorMessage(validationResult.errorMessage(), RequestContentValidator.ValidationError.WEAK_PASSWORD);
    }

    @Test
    public void testValidationSuccess() throws Exception {
        final RequestContentValidator validator = RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return Settings.EMPTY;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return ImmutableMap.of(
                    "a",
                    FieldConfiguration.of(DataType.ARRAY),
                    "b",
                    FieldConfiguration.of(DataType.BOOLEAN),
                    "c",
                    FieldConfiguration.of(DataType.OBJECT),
                    "d",
                    FieldConfiguration.of(DataType.STRING),
                    "e",
                    FieldConfiguration.of(DataType.BOOLEAN),
                    "f",
                    FieldConfiguration.of(DataType.INTEGER)
                );
            }
        });

        ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode().putObject("a");
        payload.putArray("a").add("arrray");
        payload.put("b", true).put("d", "some_string").put("e", false).put("f", 1);
        payload.putObject("c");

        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertTrue(validationResult.isValid());
        assertNull(validationResult.errorMessage());
    }

    private JsonNode xContentToJsonNode(final ToXContent toXContent) throws IOException {
        try (final var xContentBuilder = XContentFactory.jsonBuilder()) {
            toXContent.toXContent(xContentBuilder, ToXContent.EMPTY_PARAMS);
            return DefaultObjectMapper.readTree(xContentBuilder.toString());
        }
    }

    private void assertErrorMessage(final ToXContent toXContent, final RequestContentValidator.ValidationError expectedValidationError)
        throws IOException {
        final var jsonNode = xContentToJsonNode(toXContent);
        assertErrorMessage(jsonNode, expectedValidationError);
    }

    private void assertErrorMessage(final JsonNode jsonNode, final RequestContentValidator.ValidationError expectedValidationError) {
        assertThat(jsonNode.get("status").asText(), is("error"));
        assertThat(jsonNode.get("reason").asText(), is(expectedValidationError.message()));
    }

    /* ========================================================================
     * Tests for Static Utility Methods (moved from InputValidationTests)
     * ======================================================================== */

    private static String repeat(char c, int count) {
        char[] arr = new char[count];
        Arrays.fill(arr, c);
        return new String(arr);
    }

    private static <T extends Throwable> void expectThrows(Class<T> expected, Runnable runnable) {
        try {
            runnable.run();
            org.junit.Assert.fail("Expected exception of type " + expected.getName());
        } catch (Throwable t) {
            assertTrue(
                "Unexpected exception type. Expected " + expected.getName() + " but got " + t.getClass().getName(),
                expected.isInstance(t)
            );
        }
    }

    /* ---------------------- requireNonEmpty ---------------------- */

    @Test
    public void testRequireNonEmptyAcceptsNonEmpty() {
        RequestContentValidator.requireNonEmpty("field", "value");
    }

    @Test
    public void testRequireNonEmptyRejectsNull() {
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.requireNonEmpty("field", null));
    }

    @Test
    public void testRequireNonEmptyRejectsEmpty() {
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.requireNonEmpty("field", ""));
    }

    /* ---------------------- validateMaxLength ---------------------- */

    @Test
    public void testValidateMaxLengthAtBoundary() {
        String value = repeat('a', 5);
        RequestContentValidator.validateMaxLength("field", value, 5);
    }

    @Test
    public void testValidateMaxLengthRejectsOverLimit() {
        String value = repeat('a', 6);
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.validateMaxLength("field", value, 5));
    }

    /* ---------------------- validateSafeValue ---------------------- */

    @Test
    public void testValidateSafeValueAcceptsAllowedCharacters() {
        String value = "Abc123_-:xyz";
        RequestContentValidator.validateSafeValue("field", value, 50);
    }

    @Test
    public void testValidateSafeValueRejectsInvalidCharacters() {
        String value = "bad value$"; // space + $
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.validateSafeValue("field", value, 50));
    }

    @Test
    public void testValidateSafeValueRejectsTooLong() {
        String value = repeat('a', 11);
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.validateSafeValue("field", value, 10));
    }

    /* ---------------------- validateArrayEntryCount ---------------------- */

    @Test
    public void testValidateArrayEntryCountAtMaxBoundary() {
        RequestContentValidator.validateArrayEntryCount("field", RequestContentValidator.MAX_ARRAY_SIZE);
    }

    @Test
    public void testValidateArrayEntryCountRejectsAboveMax() {
        int overMax = RequestContentValidator.MAX_ARRAY_SIZE + 1;
        expectThrows(IllegalArgumentException.class, () -> RequestContentValidator.validateArrayEntryCount("field", overMax));
    }

    /* ---------------------- validateSafeValue (for IDs) ---------------------- */

    @Test
    public void testValidateSafeValueAcceptsValidId() {
        String id = "resource_123-ABC:xyz";
        RequestContentValidator.validateSafeValue("resource_id", id, RequestContentValidator.MAX_STRING_LENGTH);
    }

    @Test
    public void testValidateSafeValueRejectsInvalidCharactersInId() {
        String id = "invalid id!"; // space + !
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateSafeValue("resource_id", id, RequestContentValidator.MAX_STRING_LENGTH)
        );
    }

    @Test
    public void testValidateSafeValueRejectsTooLongId() {
        String id = repeat('a', RequestContentValidator.MAX_STRING_LENGTH + 1);
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateSafeValue("resource_id", id, RequestContentValidator.MAX_STRING_LENGTH)
        );
    }

    /* ---------------------- validateType (generic) ---------------------- */

    @Test
    public void testValidateValueInSetAcceptsValidTypeInAllowedList() {
        List<String> allowedTypes = Arrays.asList("anomaly-detector", "forecaster", "ml-model");
        RequestContentValidator.validateValueInSet(
            "resource_type",
            "anomaly-detector",
            RequestContentValidator.MAX_STRING_LENGTH,
            allowedTypes
        );
    }

    @Test
    public void testValidateValueInSetRejectsInvalidCharacters() {
        List<String> allowedTypes = List.of("anomaly-detector");
        String resourceType = "anomaly detector"; // contains space
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateValueInSet(
                "resource_type",
                resourceType,
                RequestContentValidator.MAX_STRING_LENGTH,
                allowedTypes
            )
        );
    }

    @Test
    public void testValidateValueInSetRejectsWhenNoAllowedTypesConfiguredNull() {
        expectThrows(
            IllegalStateException.class,
            () -> RequestContentValidator.validateValueInSet(
                "resource_type",
                "anomaly-detector",
                RequestContentValidator.MAX_STRING_LENGTH,
                null
            )
        );
    }

    @Test
    public void testValidateValueInSetRejectsWhenNoAllowedTypesConfiguredEmpty() {
        expectThrows(
            IllegalStateException.class,
            () -> RequestContentValidator.validateValueInSet(
                "resource_type",
                "anomaly-detector",
                RequestContentValidator.MAX_STRING_LENGTH,
                Collections.emptyList()
            )
        );
    }

    @Test
    public void testValidateValueInSetRejectsWhenTypeNotInAllowedList() {
        List<String> allowedTypes = Arrays.asList("anomaly-detector", "forecaster");
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateValueInSet(
                "resource_type",
                "ml-model",
                RequestContentValidator.MAX_STRING_LENGTH,
                allowedTypes
            )
        );
    }

    /* ---------------------- validateSafeValue (for principals) ---------------------- */

    @Test
    public void testValidateSafeValueAcceptsValidPrincipal() {
        RequestContentValidator.validateSafeValue("users", "user_123-role:1", RequestContentValidator.MAX_STRING_LENGTH);
    }

    /* ---------------------- validatePath (generic) ---------------------- */

    @Test
    public void testValidatePathAcceptsValidPath() {
        RequestContentValidator.validatePath("username_path", "user.details.name", RequestContentValidator.MAX_STRING_LENGTH);
    }

    @Test
    public void testValidatePathRejectsEmpty() {
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validatePath("username_path", "", RequestContentValidator.MAX_STRING_LENGTH)
        );
    }

    @Test
    public void testValidatePathRejectsWhitespace() {
        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validatePath("username_path", " user . name ", RequestContentValidator.MAX_STRING_LENGTH)
        );
    }

    /* ---------------------- validateNameInSet (generic) ---------------------- */

    @Test
    public void testValidateFieldValueInSetAcceptsWhenInAllowedSet() {
        Set<String> allowed = new HashSet<>();
        allowed.add("index-1");
        allowed.add("index-2");

        RequestContentValidator.validateFieldValueInSet(
            "source_index",
            "index-1",
            RequestContentValidator.MAX_STRING_LENGTH,
            allowed,
            "indices"
        );
    }

    @Test
    public void testValidateFieldValueInSetRejectsWhenNotInAllowedSet() {
        Set<String> allowed = new HashSet<>();
        allowed.add("index-1");

        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateFieldValueInSet(
                "source_index",
                "index-2",
                RequestContentValidator.MAX_STRING_LENGTH,
                allowed,
                "indices"
            )
        );
    }

    @Test
    public void testValidateFieldValueInSetRejectsWhenNoNamesConfiguredNull() {
        expectThrows(
            IllegalStateException.class,
            () -> RequestContentValidator.validateFieldValueInSet(
                "source_index",
                "index-1",
                RequestContentValidator.MAX_STRING_LENGTH,
                null,
                "indices"
            )
        );
    }

    @Test
    public void testValidateFieldValueInSetRejectsWhenNoNamesConfiguredEmpty() {
        expectThrows(
            IllegalStateException.class,
            () -> RequestContentValidator.validateFieldValueInSet(
                "source_index",
                "index-1",
                RequestContentValidator.MAX_STRING_LENGTH,
                Collections.emptySet(),
                "indices"
            )
        );
    }

    /* ---------------------- validateObjectWithStringValues (generic) ---------------------- */

    @Test
    public void testValidateNonEmptyValuesInAnObjectAllowsNull() {
        // field absent / null is allowed (optional)
        RequestContentValidator.validateNonEmptyValuesInAnObject("default_access_level", null);
    }

    @Test
    public void testValidateObjectWithStringValuesRejectsNonObjectInAnObject() throws Exception {
        JsonNode node = DefaultObjectMapper.readTree("\"string-not-object\"");

        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateNonEmptyValuesInAnObject("default_access_level", node)
        );
    }

    @Test
    public void testValidateObjectWithStringValuesRejectsEmptyObjectInAnObject() throws Exception {
        JsonNode node = DefaultObjectMapper.readTree("{}");

        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateNonEmptyValuesInAnObject("default_access_level", node)
        );
    }

    @Test
    public void testValidateNonEmptyValuesInAnObjectRejectsEmptyValue() throws Exception {
        JsonNode node = DefaultObjectMapper.readTree("{\"anomaly-detector\":\"\"}");

        expectThrows(
            IllegalArgumentException.class,
            () -> RequestContentValidator.validateNonEmptyValuesInAnObject("default_access_level", node)
        );
    }

    @Test
    public void testValidateNonEmptyValuesAcceptsNonEmptyValuesInAnObject() throws Exception {
        JsonNode node = DefaultObjectMapper.readTree("{ \"anomaly-detector\": \"rd_read_only\", \"forecaster\": \"rd_write\" }");

        // should not throw
        RequestContentValidator.validateNonEmptyValuesInAnObject("default_access_level", node);
    }

    /* ---------------------- validateStringLength ---------------------- */

    // Explicit, small limit used by the string-length tests so they stay fast and independent of the (large) default.
    private static final int CONFIGURED_MAX_STRING_LENGTH = 256;

    private static Settings settingsWithMaxStringLength(final int maxLength) {
        return Settings.builder().put(ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH, maxLength).build();
    }

    private RequestContentValidator stringValidator(final Settings settings, final DataType type) {
        return RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
            @Override
            public Object[] params() {
                return new Object[0];
            }

            @Override
            public Settings settings() {
                return settings;
            }

            @Override
            public Map<String, FieldConfiguration> allowedKeys() {
                return Map.of(
                    "description",
                    FieldConfiguration.of(DataType.STRING),
                    "backend_roles",
                    FieldConfiguration.of(DataType.ARRAY)
                );
            }
        });
    }

    private void assertStringLengthError(final ValidationResult<JsonNode> validationResult, final int expectedLimit) throws IOException {
        final JsonNode errorMessage = xContentToJsonNode(validationResult.errorMessage());
        assertThat(errorMessage.get("status").asText(), is("error"));
        assertThat(
            errorMessage.get("reason").asText(),
            is("String value exceeds the maximum allowed length of " + expectedLimit + " characters")
        );
    }

    @Test
    public void testStringLengthValidationRejectsOverConfiguredMaxLength() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.STRING
        );
        final JsonNode payload = DefaultObjectMapper.objectMapper()
            .createObjectNode()
            .put("description", repeat('a', CONFIGURED_MAX_STRING_LENGTH + 1));
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        assertStringLengthError(validationResult, CONFIGURED_MAX_STRING_LENGTH);
    }

    @Test
    public void testStringLengthValidationAcceptsAtConfiguredMaxLength() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.STRING
        );
        final JsonNode payload = DefaultObjectMapper.objectMapper()
            .createObjectNode()
            .put("description", repeat('a', CONFIGURED_MAX_STRING_LENGTH));
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertTrue(validationResult.isValid());
    }

    @Test
    public void testStringLengthValidationChecksNestedArrayElements() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.ARRAY
        );
        final ObjectNode payload = DefaultObjectMapper.objectMapper().createObjectNode();
        payload.putArray("backend_roles").add("short").add(repeat('x', CONFIGURED_MAX_STRING_LENGTH + 1));
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        assertStringLengthError(validationResult, CONFIGURED_MAX_STRING_LENGTH);
    }

    @Test
    public void testStringLengthValidationChecksPatchedContent() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.STRING
        );
        final JsonNode original = DefaultObjectMapper.objectMapper().createObjectNode().put("description", "short");
        final JsonNode patched = DefaultObjectMapper.objectMapper()
            .createObjectNode()
            .put("description", repeat('a', CONFIGURED_MAX_STRING_LENGTH + 1));
        final ValidationResult<JsonNode> validationResult = validator.validate(request, patched, original);
        assertFalse(validationResult.isValid());
        assertStringLengthError(validationResult, CONFIGURED_MAX_STRING_LENGTH);
    }

    /**
     * Regression test for issue #6434: with the default (generous) limit, a large free-form value such as a DLS query
     * must be accepted. The pre-fix hard-coded 256 limit rejected these.
     */
    @Test
    public void testStringLengthValidationDefaultAllowsLargeValue() throws Exception {
        final RequestContentValidator validator = stringValidator(Settings.EMPTY, DataType.STRING);
        // Comfortably larger than the old 256 limit, comfortably smaller than the default.
        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("description", repeat('a', 1024));
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertTrue(validationResult.isValid());
    }

    @Test
    public void testStringLengthValidationRejectsBeyondDefaultAndReportsDefaultLimit() throws Exception {
        final RequestContentValidator validator = stringValidator(Settings.EMPTY, DataType.STRING);
        final JsonNode payload = DefaultObjectMapper.objectMapper()
            .createObjectNode()
            .put("description", repeat('a', ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH_DEFAULT + 1));
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        final ValidationResult<JsonNode> validationResult = validator.validate(request);
        assertFalse(validationResult.isValid());
        assertStringLengthError(validationResult, ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH_DEFAULT);
    }

    @Test
    public void testStringLengthValidationDefaultAllowsSamlMetadataSize() throws Exception {
        final RequestContentValidator validator = stringValidator(Settings.EMPTY, DataType.STRING);
        // Size of an IdP metadata document that a 4096-character limit rejected.
        final JsonNode payload = DefaultObjectMapper.objectMapper().createObjectNode().put("description", repeat('a', 14_234));
        when(httpRequest.content()).thenReturn(new BytesArray(payload.toString()));
        assertTrue(validator.validate(request).isValid());
    }

    @Test
    public void testStringLengthValidationSkipsStoredValueOnPatch() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.STRING
        );
        final String stored = repeat('a', CONFIGURED_MAX_STRING_LENGTH + 1);
        final ObjectNode original = DefaultObjectMapper.objectMapper().createObjectNode().put("description", stored);
        original.putArray("backend_roles").add("old");
        final ObjectNode patched = DefaultObjectMapper.objectMapper().createObjectNode().put("description", stored);
        patched.putArray("backend_roles").add("new");
        assertTrue(validator.validate(request, patched, original).isValid());
    }

    @Test
    public void testStringLengthValidationSkipsStoredValueWithOriginalContent() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.ARRAY
        );
        final String stored = repeat('x', CONFIGURED_MAX_STRING_LENGTH + 1);
        final ObjectNode original = DefaultObjectMapper.objectMapper().createObjectNode();
        original.putArray("backend_roles").add(stored);
        // The stored value moves to a new array position; it is still the stored value.
        final ObjectNode patched = DefaultObjectMapper.objectMapper().createObjectNode();
        patched.putArray("backend_roles").add("added").add(stored);
        assertTrue(validator.withOriginalContent(original).validate(request, patched).isValid());
    }

    @Test
    public void testStringLengthValidationRejectsStoredValueAddedAgain() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.ARRAY
        );
        final String stored = repeat('x', CONFIGURED_MAX_STRING_LENGTH + 1);
        final ObjectNode original = DefaultObjectMapper.objectMapper().createObjectNode();
        original.putArray("backend_roles").add(stored);
        final ObjectNode patched = DefaultObjectMapper.objectMapper().createObjectNode();
        patched.putArray("backend_roles").add(stored).add(stored);
        final ValidationResult<JsonNode> validationResult = validator.withOriginalContent(original).validate(request, patched);
        assertFalse(validationResult.isValid());
        assertStringLengthError(validationResult, CONFIGURED_MAX_STRING_LENGTH);
    }

    @Test
    public void testStringLengthValidationRejectsChangedLongValueOnPatch() throws Exception {
        final RequestContentValidator validator = stringValidator(
            settingsWithMaxStringLength(CONFIGURED_MAX_STRING_LENGTH),
            DataType.STRING
        );
        final JsonNode original = DefaultObjectMapper.objectMapper()
            .createObjectNode()
            .put("description", repeat('a', CONFIGURED_MAX_STRING_LENGTH + 1));
        final JsonNode patched = DefaultObjectMapper.objectMapper()
            .createObjectNode()
            .put("description", repeat('b', CONFIGURED_MAX_STRING_LENGTH + 1));
        final ValidationResult<JsonNode> validationResult = validator.validate(request, patched, original);
        assertFalse(validationResult.isValid());
        assertStringLengthError(validationResult, CONFIGURED_MAX_STRING_LENGTH);
    }

}
