/*
 * Copyright 2015-2018 _floragunn_ GmbH
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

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

package org.opensearch.security.test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.support.WriteRequest.RefreshPolicy;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.test.helper.file.FileHelper;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

public class DynamicSecurityConfig {

    private String securityIndexName = ".opendistro_security";
    private String securityConfig = "config.yml";
    private String securityRoles = "roles.yml";
    private String securityTenants = "roles_tenants.yml";
    private String securityRolesMapping = "roles_mapping.yml";
    private String securityInternalUsers = "internal_users.yml";
    private String securityActionGroups = "action_groups.yml";
    private String securityNodesDn = "nodes_dn.yml";
    private String securityAllowlist = "allowlist.yml";
    private String securityAudit = "audit.yml";
    private String securityConfigAsYamlString = null;
    private String legacyConfigFolder = "";
    private String privilegesEvaluationType = null;

    public String getSecurityIndexName() {
        return securityIndexName;
    }

    public DynamicSecurityConfig setSecurityIndexName(String securityIndexName) {
        this.securityIndexName = securityIndexName;
        return this;
    }

    public DynamicSecurityConfig setConfig(String securityConfig) {
        this.securityConfig = securityConfig;
        return this;
    }

    public DynamicSecurityConfig setConfigAsYamlString(String securityConfigAsYamlString) {
        this.securityConfigAsYamlString = securityConfigAsYamlString;
        return this;
    }

    public DynamicSecurityConfig setPrivilegesEvaluationType(String privilegesEvaluationType) {
        this.privilegesEvaluationType = privilegesEvaluationType;
        return this;
    }

    public DynamicSecurityConfig setSecurityRoles(String securityRoles) {
        this.securityRoles = securityRoles;
        return this;
    }

    public DynamicSecurityConfig setSecurityRolesMapping(String securityRolesMapping) {
        this.securityRolesMapping = securityRolesMapping;
        return this;
    }

    public DynamicSecurityConfig setSecurityInternalUsers(String securityInternalUsers) {
        this.securityInternalUsers = securityInternalUsers;
        return this;
    }

    public DynamicSecurityConfig setSecurityActionGroups(String securityActionGroups) {
        this.securityActionGroups = securityActionGroups;
        return this;
    }

    public DynamicSecurityConfig setSecurityNodesDn(String nodesDn) {
        this.securityNodesDn = nodesDn;
        return this;
    }

    public DynamicSecurityConfig setSecurityAllowlist(String allowlist) {
        this.securityAllowlist = allowlist;
        return this;
    }

    public DynamicSecurityConfig setSecurityAudit(String audit) {
        this.securityAudit = audit;
        return this;
    }

    public List<IndexRequest> getDynamicConfig(String folder) {

        final String prefix = legacyConfigFolder + (folder == null ? "" : folder + "/");

        List<IndexRequest> ret = new ArrayList<IndexRequest>();

        ret.add(
            new IndexRequest(securityIndexName).id(CType.CONFIG.toLCString())
                .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                .source(CType.CONFIG.toLCString(), withPrivilegesEvaluationType(readConfig(prefix)))
        );

        ret.add(
            new IndexRequest(securityIndexName).id(CType.ACTIONGROUPS.toLCString())
                .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                .source(CType.ACTIONGROUPS.toLCString(), FileHelper.readYamlContent(prefix + securityActionGroups))
        );

        ret.add(
            new IndexRequest(securityIndexName).id(CType.INTERNALUSERS.toLCString())
                .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                .source(CType.INTERNALUSERS.toLCString(), FileHelper.readYamlContent(prefix + securityInternalUsers))
        );

        ret.add(
            new IndexRequest(securityIndexName).id(CType.ROLES.toLCString())
                .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                .source(CType.ROLES.toLCString(), FileHelper.readYamlContent(prefix + securityRoles))
        );

        ret.add(
            new IndexRequest(securityIndexName).id(CType.ROLESMAPPING.toLCString())
                .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                .source(CType.ROLESMAPPING.toLCString(), FileHelper.readYamlContent(prefix + securityRolesMapping))
        );
        if ("".equals(legacyConfigFolder)) {
            ret.add(
                new IndexRequest(securityIndexName).id(CType.TENANTS.toLCString())
                    .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                    .source(CType.TENANTS.toLCString(), FileHelper.readYamlContent(prefix + securityTenants))
            );
        }

        if (FileHelper.classpathResourceExists(prefix + securityNodesDn)) {
            ret.add(
                new IndexRequest(securityIndexName).id(CType.NODESDN.toLCString())
                    .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                    .source(CType.NODESDN.toLCString(), FileHelper.readYamlContent(prefix + securityNodesDn))
            );

        }

        final String allowlistYmlFile = prefix + securityAllowlist;
        if (FileHelper.classpathResourceExists(allowlistYmlFile)) {
            ret.add(
                new IndexRequest(securityIndexName).id(CType.ALLOWLIST.toLCString())
                    .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                    .source(CType.ALLOWLIST.toLCString(), FileHelper.readYamlContent(allowlistYmlFile))
            );
        }

        final String auditYmlFile = prefix + securityAudit;
        if (FileHelper.classpathResourceExists(auditYmlFile)) {
            ret.add(
                new IndexRequest(securityIndexName).id(CType.AUDIT.toLCString())
                    .setRefreshPolicy(RefreshPolicy.IMMEDIATE)
                    .source(CType.AUDIT.toLCString(), FileHelper.readYamlContent(auditYmlFile))
            );
        }

        return Collections.unmodifiableList(ret);
    }

    private BytesReference readConfig(String prefix) {
        return securityConfigAsYamlString == null
            ? FileHelper.readYamlContent(prefix + securityConfig)
            : FileHelper.readYamlContentFromString(securityConfigAsYamlString);
    }

    private BytesReference withPrivilegesEvaluationType(BytesReference configJson) {
        if (privilegesEvaluationType == null) {
            return configJson;
        }
        try {
            JsonNode root = DefaultObjectMapper.readTree(configJson.utf8ToString());
            ObjectNode dynamic = (ObjectNode) root.get("config").get("dynamic");
            dynamic.put("privileges_evaluation_type", privilegesEvaluationType);
            return new BytesArray(DefaultObjectMapper.writeValueAsString(root, false));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

}
