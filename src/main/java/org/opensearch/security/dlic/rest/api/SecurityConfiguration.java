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

import java.util.Objects;
import java.util.Optional;

import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;

import tools.jackson.databind.JsonNode;

public class SecurityConfiguration {

    private final String entityName;

    private final boolean entityExists;

    private final JsonNode requestContent;

    private final SecurityDynamicConfiguration<?> configuration;

    private final String[] affectedEntityNames;

    private SecurityConfiguration(
        final String entityName,
        final boolean entityExists,
        final JsonNode requestContent,
        final SecurityDynamicConfiguration<?> configuration
    ) {
        this(entityName, entityExists, requestContent, configuration, null);
    }

    private SecurityConfiguration(
        final String entityName,
        final boolean entityExists,
        final JsonNode requestContent,
        final SecurityDynamicConfiguration<?> configuration,
        final String[] affectedEntityNames
    ) {
        this.entityName = entityName;
        this.entityExists = entityExists;
        this.requestContent = requestContent;
        this.configuration = configuration;
        this.affectedEntityNames = affectedEntityNames;
    }

    private SecurityConfiguration(
        final String entityName,
        final boolean entityExists,
        final SecurityDynamicConfiguration<?> configuration
    ) {
        this(entityName, entityExists, null, configuration);
    }

    public SecurityDynamicConfiguration<?> configuration() {
        return configuration;
    }

    public boolean entityExists() {
        return entityExists;
    }

    public JsonNode requestContent() {
        return requestContent;
    }

    public Optional<String> maybeEntityName() {
        return Optional.ofNullable(entityName);
    }

    public String entityName() {
        return maybeEntityName().orElse("empty");
    }

    /**
     * Entity names touched by this write. Single-entity requests return that name;
     * multi-entity patches return every patched name. {@code null} means the set is unknown.
     */
    public String[] affectedEntityNames() {
        if (affectedEntityNames != null && affectedEntityNames.length > 0) {
            return affectedEntityNames;
        }
        return maybeEntityName().map(name -> new String[] { name }).orElse(null);
    }

    public SecurityConfiguration withAffectedEntityNames(final String[] affectedEntityNames) {
        return new SecurityConfiguration(entityName, entityExists, requestContent, configuration, affectedEntityNames);
    }

    public static SecurityConfiguration of(final String entityName, final SecurityDynamicConfiguration<?> configuration) {
        Objects.requireNonNull(configuration, "configuration hasn't been set");
        return new SecurityConfiguration(entityName, configuration.exists(entityName), configuration);
    }

    public static SecurityConfiguration of(
        final JsonNode requestContent,
        final String entityName,
        final SecurityDynamicConfiguration<?> configuration
    ) {
        Objects.requireNonNull(configuration, "configuration hasn't been set");
        Objects.requireNonNull(requestContent, "requestContent hasn't been set");
        return new SecurityConfiguration(entityName, configuration.exists(entityName), requestContent, configuration);
    }

}
