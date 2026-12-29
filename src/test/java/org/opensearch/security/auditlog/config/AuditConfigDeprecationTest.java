/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.security.auditlog.config;

import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import org.opensearch.common.SuppressLoggerChecks;
import org.opensearch.common.logging.DeprecationLogger;
import org.opensearch.security.DefaultObjectMapper;

import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;
import tools.jackson.core.type.TypeReference;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * The deprecation warning for combining 'disabled_categories' with 'disabled_rest_categories' /
 * 'disabled_transport_categories' must only be logged when both actually disable categories. Serializing a filter
 * writes all three keys, so the warning must not depend on key presence alone.
 */
@RunWith(MockitoJUnitRunner.class)
public class AuditConfigDeprecationTest {

    private static final String DEPRECATION_KEY = "disabled_rest_transport_categories";

    @Mock
    private DeprecationLogger deprecationLogger;

    private DeprecationLogger original;

    @Before
    public void before() {
        original = AuditConfig.Filter.DEPRECATION_LOGGER;
        AuditConfig.Filter.DEPRECATION_LOGGER = deprecationLogger;
    }

    @After
    public void after() {
        AuditConfig.Filter.DEPRECATION_LOGGER = original;
    }

    @Test
    public void unifiedCategoriesDoNotWarnAfterSerializationRoundTrip() throws Exception {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(
            Map.of("disabled_categories", List.of("AUTHENTICATED", "GRANTED_PRIVILEGES"))
        );

        final String json = DefaultObjectMapper.writeValueAsString(filter, false);
        assertThat(json, containsString("\"disabled_rest_categories\":[]"));
        assertThat(json, containsString("\"disabled_transport_categories\":[]"));

        assertSameCategories(filter, parse(json));
        verifyNoInteractions(deprecationLogger);
    }

    @Test
    public void splitCategoriesDoNotWarnAfterSerializationRoundTrip() throws Exception {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(
            Map.of("disabled_rest_categories", List.of("AUTHENTICATED"), "disabled_transport_categories", List.of("GRANTED_PRIVILEGES"))
        );

        final String json = DefaultObjectMapper.writeValueAsString(filter, false);
        assertThat(json, containsString("\"disabled_categories\":[]"));

        assertSameCategories(filter, parse(json));
        verifyNoInteractions(deprecationLogger);
    }

    @Test
    public void singleSplitCategoryDoesNotWarnAfterSerializationRoundTrip() throws Exception {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(Map.of("disabled_rest_categories", List.of("AUTHENTICATED")));

        assertSameCategories(filter, parse(DefaultObjectMapper.writeValueAsString(filter, false)));
        verifyNoInteractions(deprecationLogger);
    }

    @Test
    public void noCategorySettingsDoNotWarnAfterSerializationRoundTrip() throws Exception {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(Map.of());

        assertSameCategories(filter, parse(DefaultObjectMapper.writeValueAsString(filter, false)));
        verifyNoInteractions(deprecationLogger);
    }

    @Test
    @SuppressLoggerChecks(reason = "Mockito matchers verify logger calls rather than emit messages")
    public void unifiedAndSplitCategoriesWarn() {
        AuditConfig.Filter.from(
            Map.of("disabled_categories", List.of("AUTHENTICATED"), "disabled_rest_categories", List.of("GRANTED_PRIVILEGES"))
        );

        verify(deprecationLogger).deprecate(eq(DEPRECATION_KEY), anyString());
    }

    @Test
    @SuppressLoggerChecks(reason = "Mockito matchers verify logger calls rather than emit messages")
    public void unifiedAndSplitCategoriesStillWarnAfterSerializationRoundTrip() throws Exception {
        final AuditConfig.Filter filter = AuditConfig.Filter.from(
            Map.of("disabled_categories", List.of("AUTHENTICATED"), "disabled_transport_categories", List.of("GRANTED_PRIVILEGES"))
        );

        assertSameCategories(filter, parse(DefaultObjectMapper.writeValueAsString(filter, false)));
        verify(deprecationLogger, times(2)).deprecate(eq(DEPRECATION_KEY), anyString());
    }

    @Test
    public void splitCategoriesAloneDoNotWarn() {
        AuditConfig.Filter.from(
            Map.of("disabled_rest_categories", List.of("AUTHENTICATED"), "disabled_transport_categories", List.of("GRANTED_PRIVILEGES"))
        );

        verifyNoInteractions(deprecationLogger);
    }

    @Test
    public void emptySettingsAlongsideNonEmptySettingsDoNotWarn() {
        AuditConfig.Filter.from(Map.of("disabled_categories", List.of(), "disabled_rest_categories", List.of("AUTHENTICATED")));
        AuditConfig.Filter.from(Map.of("disabled_categories", List.of("AUTHENTICATED"), "disabled_transport_categories", List.of()));

        verifyNoInteractions(deprecationLogger);
    }

    private static AuditConfig.Filter parse(String json) throws Exception {
        return AuditConfig.Filter.from(DefaultObjectMapper.readValue(json, new TypeReference<Map<String, Object>>() {
        }));
    }

    private static void assertSameCategories(AuditConfig.Filter expected, AuditConfig.Filter actual) {
        assertThat(actual.getDisabledCategories(), is(expected.getDisabledCategories()));
        assertThat(actual.getDisabledRestCategories(), is(expected.getDisabledRestCategories()));
        assertThat(actual.getDisabledTransportCategories(), is(expected.getDisabledTransportCategories()));
    }
}
