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

package org.opensearch.security.action.configupdate;

import java.io.IOException;

import org.opensearch.Version;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.action.support.nodes.BaseNodesRequest;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;

public class ConfigUpdateRequest extends BaseNodesRequest<ConfigUpdateRequest> {

    private String[] configTypes;
    private String[] entityNames;
    /**
     * When false, this request only flushes the named users from the auth cache and skips
     * configuration reload. Cache-flush requests set this to false. Config writes keep the
     * default of true so every node still reloads the written document.
     */
    private boolean reloadConfiguration = true;

    public ConfigUpdateRequest(StreamInput in) throws IOException {
        super(in);
        this.configTypes = in.readStringArray();
        if (in.getVersion().onOrAfter(Version.V_3_1_0)) {
            this.entityNames = in.readOptionalStringArray();
        }
        if (in.getVersion().onOrAfter(Version.V_3_11_0)) {
            this.reloadConfiguration = in.readBoolean();
        } else if (this.entityNames != null && this.entityNames.length > 0) {
            // Before 3.11 only the per-user cache flush set entity names, and that path skipped reload.
            this.reloadConfiguration = false;
        }
    }

    public ConfigUpdateRequest() {
        super(new String[0]);
    }

    public ConfigUpdateRequest(String[] configTypes) {
        this();
        setConfigTypes(configTypes);
    }

    public ConfigUpdateRequest(String[] configTypes, String[] entityNames) {
        this();
        setConfigTypes(configTypes);
        setEntityNames(entityNames);
    }

    public ConfigUpdateRequest(String configType, String[] entityNames) {
        this();
        setConfigTypes(new String[] { configType });
        setEntityNames(entityNames);
        // Historical constructor used by the per-user cache flush endpoint.
        this.reloadConfiguration = false;
    }

    @Override
    public void writeTo(final StreamOutput out) throws IOException {
        super.writeTo(out);
        out.writeStringArray(configTypes);
        if (out.getVersion().onOrAfter(Version.V_3_1_0)) {
            if (out.getVersion().onOrAfter(Version.V_3_11_0)) {
                out.writeOptionalStringArray(entityNames);
                out.writeBoolean(reloadConfiguration);
            } else if (!reloadConfiguration) {
                // Older nodes treat any non-null entityNames as a cache flush and skip reload.
                // Config writes therefore omit entity names when talking to those nodes.
                out.writeOptionalStringArray(entityNames);
            } else {
                out.writeOptionalStringArray(null);
            }
        }
    }

    public String[] getConfigTypes() {
        return configTypes;
    }

    public void setConfigTypes(final String[] configTypes) {
        this.configTypes = configTypes;
    }

    public String[] getEntityNames() {
        return entityNames;
    }

    public void setEntityNames(final String[] entityNames) {
        this.entityNames = entityNames;
    }

    public boolean isReloadConfiguration() {
        return reloadConfiguration;
    }

    public void setReloadConfiguration(final boolean reloadConfiguration) {
        this.reloadConfiguration = reloadConfiguration;
    }

    @Override
    public ActionRequestValidationException validate() {
        if (configTypes == null || configTypes.length == 0) {
            return new ActionRequestValidationException();
        } else if (configTypes.length > 1 && (entityNames != null && entityNames.length > 1)) {
            return new ActionRequestValidationException();
        }
        return null;
    }
}
