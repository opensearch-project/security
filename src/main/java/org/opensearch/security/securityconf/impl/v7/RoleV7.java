/*
 * Copyright 2015-2017 floragunn GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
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

package org.opensearch.security.securityconf.impl.v7;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.io.StringReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import org.opensearch.OpenSearchCorruptionException;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.securityconf.Hideable;
import org.opensearch.security.securityconf.StaticDefinable;

public class RoleV7 implements Hideable, StaticDefinable {

    private boolean reserved;
    private boolean hidden;
    @JsonProperty(value = "static")
    private boolean _static;
    private String description;
    private List<String> cluster_permissions = Collections.emptyList();
    private List<Index> index_permissions = Collections.emptyList();
    private List<Tenant> tenant_permissions = Collections.emptyList();

    public RoleV7() {

    }

    public static RoleV7 fromYamlString(String yamlString) throws IOException {
        try (Reader yamlReader = new StringReader(yamlString)) {
            return fromYaml(yamlReader);
        }
    }

    /**
     * Converts any validation error exceptions into runtime exceptions. Only use when you are sure that is safe;
     * useful for tests.
     */
    public static RoleV7 fromYamlStringUnchecked(String yamlString) {
        try (Reader yamlReader = new StringReader(yamlString)) {
            return fromYaml(yamlReader);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    public static RoleV7 fromYaml(URL yamlFile) throws IOException {
        try (InputStream in = yamlFile.openStream(); Reader yamlReader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            return fromYaml(yamlReader);
        }
    }

    public static RoleV7 fromYaml(Reader yamlReader) throws IOException {
        return DefaultObjectMapper.yamlMapper().readValue(yamlReader, RoleV7.class);
    }

    /**
     * Does additional validations regarding limitiations of plugin permissions files.
     * The returned role's cluster permissions are a mutable list, even when the file omits the key,
     * because the plugin subject's grants are added to them.
     */
    public static RoleV7 fromPluginPermissionsFile(URL pluginPermissionsFile) throws IOException {
        RoleV7 role = fromYaml(pluginPermissionsFile);
        role.cluster_permissions = role.cluster_permissions == null ? new ArrayList<>() : new ArrayList<>(role.cluster_permissions);
        if (role.index_permissions == null) {
            role.index_permissions = Collections.emptyList();
        }

        if (role.tenant_permissions != null && !role.tenant_permissions.isEmpty()) {
            throw new OpenSearchCorruptionException(
                "Unsupported key tenant_permissions. Only 'cluster_permissions' and 'index_permissions' are allowed."
            );
        }

        return role;
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof RoleV7 roleV7)) {
            return false;
        }
        return Objects.equals(cluster_permissions, roleV7.cluster_permissions)
            && Objects.equals(index_permissions, roleV7.index_permissions)
            && Objects.equals(tenant_permissions, roleV7.tenant_permissions);
    }

    @Override
    public int hashCode() {
        return Objects.hash(cluster_permissions, index_permissions, tenant_permissions);
    }

    public static class Index {

        private List<String> index_patterns = Collections.emptyList();
        private String dls;
        private List<String> fls = Collections.emptyList();
        private List<String> masked_fields = Collections.emptyList();
        private List<String> allowed_actions = Collections.emptyList();
        @JsonInclude(JsonInclude.Include.NON_DEFAULT)
        private boolean restrict_to_alias;

        public Index() {
            super();
        }

        public List<String> getIndex_patterns() {
            return index_patterns;
        }

        public void setIndex_patterns(List<String> index_patterns) {
            this.index_patterns = index_patterns;
        }

        public String getDls() {
            return dls;
        }

        public void setDls(String dls) {
            this.dls = dls;
        }

        public List<String> getFls() {
            return fls;
        }

        public void setFls(List<String> fls) {
            this.fls = fls;
        }

        public List<String> getMasked_fields() {
            return masked_fields;
        }

        public void setMasked_fields(List<String> masked_fields) {
            this.masked_fields = masked_fields;
        }

        public List<String> getAllowed_actions() {
            return allowed_actions;
        }

        public void setAllowed_actions(List<String> allowed_actions) {
            this.allowed_actions = allowed_actions;
        }

        /**
         * Returns true if a matching alias or data stream is covered only for requests that name it. For the actions of
         * this permission, its member indices and other aliases and data streams over them are then not available,
         * also not through other permissions.
         */
        public boolean isRestrict_to_alias() {
            return restrict_to_alias;
        }

        /**
         * Sets the value returned by {@link #isRestrict_to_alias()}.
         *
         * @param restrict_to_alias the new value
         */
        public void setRestrict_to_alias(boolean restrict_to_alias) {
            this.restrict_to_alias = restrict_to_alias;
        }

        @Override
        public String toString() {
            return "Index [index_patterns="
                + index_patterns
                + ", dls="
                + dls
                + ", fls="
                + fls
                + ", masked_fields="
                + masked_fields
                + ", allowed_actions="
                + allowed_actions
                + ", restrict_to_alias="
                + restrict_to_alias
                + "]";
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Index index)) {
                return false;
            }
            return Objects.equals(index_patterns, index.index_patterns)
                && Objects.equals(dls, index.dls)
                && Objects.equals(fls, index.fls)
                && Objects.equals(masked_fields, index.masked_fields)
                && Objects.equals(allowed_actions, index.allowed_actions)
                && restrict_to_alias == index.restrict_to_alias;
        }

        @Override
        public int hashCode() {
            return Objects.hash(index_patterns, dls, fls, masked_fields, allowed_actions, restrict_to_alias);
        }
    }

    public static class Tenant {

        private List<String> tenant_patterns = Collections.emptyList();
        private List<String> allowed_actions = Collections.emptyList();

        public Tenant() {
            super();
        }

        public List<String> getTenant_patterns() {
            return tenant_patterns;
        }

        public void setTenant_patterns(List<String> tenant_patterns) {
            this.tenant_patterns = tenant_patterns;
        }

        public List<String> getAllowed_actions() {
            return allowed_actions;
        }

        public void setAllowed_actions(List<String> allowed_actions) {
            this.allowed_actions = allowed_actions;
        }

        @Override
        public String toString() {
            return "Tenant [tenant_patterns=" + tenant_patterns + ", allowed_actions=" + allowed_actions + "]";
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Tenant tenant)) {
                return false;
            }
            return Objects.equals(tenant_patterns, tenant.tenant_patterns) && Objects.equals(allowed_actions, tenant.allowed_actions);
        }

        @Override
        public int hashCode() {
            return Objects.hash(tenant_patterns, allowed_actions);
        }
    }

    public boolean isHidden() {
        return hidden;
    }

    public void setHidden(boolean hidden) {
        this.hidden = hidden;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public List<String> getCluster_permissions() {
        return cluster_permissions;
    }

    public void setCluster_permissions(List<String> cluster_permissions) {
        this.cluster_permissions = cluster_permissions;
    }

    public List<Index> getIndex_permissions() {
        return index_permissions;
    }

    public void setIndex_permissions(List<Index> index_permissions) {
        this.index_permissions = index_permissions;
    }

    public List<Tenant> getTenant_permissions() {
        return tenant_permissions;
    }

    public void setTenant_permissions(List<Tenant> tenant_permissions) {
        this.tenant_permissions = tenant_permissions;
    }

    public boolean isReserved() {
        return reserved;
    }

    public void setReserved(boolean reserved) {
        this.reserved = reserved;
    }

    @JsonProperty(value = "static")
    public boolean isStatic() {
        return _static;
    }

    @JsonProperty(value = "static")
    public void setStatic(boolean _static) {
        this._static = _static;
    }

    @Override
    public String toString() {
        return "RoleV7 [reserved="
            + reserved
            + ", hidden="
            + hidden
            + ", _static="
            + _static
            + ", description="
            + description
            + ", cluster_permissions="
            + cluster_permissions
            + ", index_permissions="
            + index_permissions
            + ", tenant_permissions="
            + tenant_permissions
            + "]";
    }

}
