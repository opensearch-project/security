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

import org.opensearch.common.settings.Settings;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.ConfigurationRepository;
import org.opensearch.security.privileges.PrivilegesConfiguration;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecurityIndexIdentity;

public class SecurityApiDependencies {
    private AdminDNs adminDNs;
    private final ConfigurationRepository configurationRepository;
    private final RestApiAuthorizationEvaluator restApiAuthorizationEvaluator;
    private final AuditLog auditLog;
    private volatile Settings settings;
    private final SecurityIndexIdentity securityIndex;

    private final PrivilegesConfiguration privilegesConfiguration;

    public SecurityApiDependencies(
        final AdminDNs adminDNs,
        final ConfigurationRepository configurationRepository,
        final PrivilegesConfiguration privilegesConfiguration,
        final RestApiAuthorizationEvaluator restApiAuthorizationEvaluator,
        final AuditLog auditLog,
        final Settings settings
    ) {
        this.adminDNs = adminDNs;
        this.configurationRepository = configurationRepository;
        this.privilegesConfiguration = privilegesConfiguration;
        this.restApiAuthorizationEvaluator = restApiAuthorizationEvaluator;
        this.auditLog = auditLog;
        this.settings = settings;
        this.securityIndex = new SecurityIndexIdentity(settings);
    }

    public AdminDNs adminDNs() {
        return adminDNs;
    }

    public PrivilegesConfiguration privilegesConfiguration() {
        return privilegesConfiguration;
    }

    public ConfigurationRepository configurationRepository() {
        return configurationRepository;
    }

    public RestApiAuthorizationEvaluator restApiAuthorizationEvaluator() {
        return restApiAuthorizationEvaluator;
    }

    public AuditLog auditLog() {
        return auditLog;
    }

    public Settings settings() {
        return settings;
    }

    /**
     * Applies a new value of the dynamic REST API string length limit to the settings that request validators read.
     *
     * @param maxStringLength the new limit in characters
     */
    public void updateRestApiMaxStringLength(final int maxStringLength) {
        this.settings = Settings.builder().put(settings).put(ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH, maxStringLength).build();
    }

    public String securityIndexName() {
        return securityIndex.getName();
    }
}
