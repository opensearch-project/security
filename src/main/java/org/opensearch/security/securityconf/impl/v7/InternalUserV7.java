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

import java.util.Collections;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;

import org.opensearch.security.securityconf.Hashed;
import org.opensearch.security.securityconf.Hideable;
import org.opensearch.security.securityconf.StaticDefinable;
import org.opensearch.security.setting.DeprecatedSettings;

import tools.jackson.databind.exc.UnrecognizedPropertyException;

public class InternalUserV7 implements Hideable, Hashed, StaticDefinable {

    private String hash;
    private boolean reserved;
    private boolean hidden;
    private boolean enabled;
    @JsonProperty(value = "static")
    private boolean _static;
    private List<String> backend_roles = Collections.emptyList();
    private Map<String, String> attributes = Collections.emptyMap();
    private String description;
    private List<String> opendistro_security_roles = Collections.emptyList();

    private InternalUserV7(String hash, boolean reserved, boolean hidden, List<String> backend_roles, Map<String, String> attributes) {
        super();
        this.hash = hash;
        this.reserved = reserved;
        this.hidden = hidden;
        this.backend_roles = backend_roles;
        this.attributes = attributes;
        this.enabled = true;
    }

    private InternalUserV7(
        String hash,
        boolean reserved,
        boolean hidden,
        List<String> backend_roles,
        Map<String, String> attributes,
        Boolean enabled
    ) {
        super();
        this.hash = hash;
        this.reserved = reserved;
        this.hidden = hidden;
        this.backend_roles = backend_roles;
        this.attributes = attributes;
        this.enabled = enabled;
    }

    public InternalUserV7() {
        super();
        // default constructor
    }

    public String getHash() {
        return hash;
    }

    public void setHash(String hash) {
        this.hash = hash;
    }

    public boolean isHidden() {
        return hidden;
    }

    public void setHidden(boolean hidden) {
        this.hidden = hidden;
    }

    public List<String> getBackend_roles() {
        return backend_roles;
    }

    public void setBackend_roles(List<String> backend_roles) {
        this.backend_roles = backend_roles;
    }

    public List<String> getOpendistro_security_roles() {
        return opendistro_security_roles;
    }

    public void setOpendistro_security_roles(List<String> opendistro_security_roles) {
        this.opendistro_security_roles = opendistro_security_roles;
    }

    public Map<String, String> getAttributes() {
        return attributes;
    }

    public void setAttributes(Map<String, String> attributes) {
        this.attributes = attributes;
    }

    public boolean enabled() {
        return this.enabled;
    }

    @Override
    public String toString() {
        return "InternalUserV7 [hash="
            + hash
            + ", enabled="
            + enabled
            + ", reserved="
            + reserved
            + ", hidden="
            + hidden
            + ", _static="
            + _static
            + ", backend_roles="
            + backend_roles
            + ", attributes="
            + attributes
            + ", description="
            + description
            + "]";
    }

    @Override
    @JsonIgnore
    public void clearHash() {
        hash = "";
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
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

    /**
     * Accepts the removed top-level {@code service} field with a deprecation message and rejects any other unknown field.
     * @param name the field name
     * @param value the field value, which is not used
     * @throws UnrecognizedPropertyException if the field is not {@code service}
     */
    @JsonAnySetter
    public void unknownPropertiesHandler(String name, Object value) {
        switch (name) {
            case "service":
                DeprecatedSettings.logCustomDeprecationMessage(
                    "In InternalUser, the field is ignored because service accounts were removed",
                    name
                );
                break;
            default:
                throw new UnrecognizedPropertyException(
                    null,
                    "Unrecognized field " + name + " present in the input data for InternalUser config",
                    null,
                    InternalUserV7.class,
                    name,
                    null
                );
        }
    }
}
