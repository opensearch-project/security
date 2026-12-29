/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources.api.share;

import java.io.IOException;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonProperty;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.action.DocRequest;
import org.opensearch.core.common.Strings;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.resources.sharing.ShareWith;

/**
 * This class represents a request to share access to a resource.
 *
 */
public class ShareRequest extends ActionRequest implements DocRequest {

    @JsonProperty("resource_id")
    private final String resourceId;
    @JsonProperty("resource_type")
    private final String resourceType;
    private final String resourceIndex;
    @JsonProperty("share_with")
    private final ShareWith shareWith;
    @JsonProperty("add")
    private final ShareWith add;
    @JsonProperty("revoke")
    private final ShareWith revoke;
    /** True if general_access was explicitly present in the patch request (even if null). */
    private final boolean generalAccessPresent;
    @JsonProperty("general_access")
    private final String generalAccess;

    private final RestRequest.Method method;

    /**
     * Private constructor to enforce usage of Builder
     */
    private ShareRequest(Builder builder) {
        this.resourceId = builder.resourceId;
        this.resourceType = builder.resourceType;
        this.resourceIndex = builder.resourceIndex;
        this.shareWith = builder.shareWith;
        this.add = builder.add;
        this.revoke = builder.revoke;
        this.generalAccessPresent = builder.generalAccessPresent;
        this.generalAccess = builder.generalAccess;
        this.method = builder.method;
    }

    public ShareRequest(StreamInput in) throws IOException {
        super(in);
        this.method = in.readEnum(RestRequest.Method.class);
        this.resourceId = in.readString();
        this.resourceIndex = in.readString();
        this.resourceType = in.readString();
        this.shareWith = in.readOptionalWriteable(ShareWith::new);
        this.add = in.readOptionalWriteable(ShareWith::new);
        this.revoke = in.readOptionalWriteable(ShareWith::new);
        this.generalAccessPresent = in.readBoolean();
        this.generalAccess = in.readOptionalString();
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeEnum(method);
        out.writeString(resourceId);
        out.writeString(resourceIndex);
        out.writeString(resourceType);
        out.writeOptionalWriteable(shareWith);
        out.writeOptionalWriteable(add);
        out.writeOptionalWriteable(revoke);
        out.writeBoolean(generalAccessPresent);
        out.writeOptionalString(generalAccess);
    }

    @Override
    public ActionRequestValidationException validate() {
        var arv = new ActionRequestValidationException();
        if (Strings.isNullOrEmpty(resourceType) || Strings.isNullOrEmpty(resourceId)) {
            arv.addValidationError("resource_id and resource_type must be present");
            throw arv;
        }

        // no further check needed in case of GET
        if (method == RestRequest.Method.GET) {
            return null;
        }
        // either of shareWith or patch must be present in the request
        if (shareWith == null && method == RestRequest.Method.PUT) {
            arv.addValidationError("share_with is required");
            throw arv;
        }
        if ((method == RestRequest.Method.PATCH || method == RestRequest.Method.POST)
            && add == null
            && revoke == null
            && !generalAccessPresent) {
            arv.addValidationError("at least one of add, revoke, or general_access must be present");
            throw arv;
        }
        return null;
    }

    public ShareWith getShareWith() {
        return shareWith;
    }

    public ShareWith getAdd() {
        return add;
    }

    public ShareWith getRevoke() {
        return revoke;
    }

    public boolean isGeneralAccessPresent() {
        return generalAccessPresent;
    }

    public String getGeneralAccess() {
        return generalAccess;
    }

    public RestRequest.Method getMethod() {
        return method;
    }

    @Override
    public String type() {
        return resourceType;
    }

    /**
     * Get the index that this request operates on
     *
     * @return the index
     */
    @Override
    public String index() {
        return resourceIndex;
    }

    /**
     * Get the id of the document for this request
     *
     * @return the id
     */
    @Override
    public String id() {
        return resourceId;
    }

    /**
     * Builder for ShareRequest
     */
    public static class Builder {
        String resourceId;
        String resourceIndex;
        String resourceType;
        ShareWith shareWith;
        ShareWith add;
        ShareWith revoke;
        boolean generalAccessPresent;
        String generalAccess;
        RestRequest.Method method;

        public void resourceId(String resourceId) {
            this.resourceId = resourceId;
        }

        public void resourceIndex(String resourceIndex) {
            this.resourceIndex = resourceIndex;
        }

        public void resourceType(String resourceType) {
            this.resourceType = resourceType;
        }

        public void shareWith(ShareWith shareWith) {
            this.shareWith = shareWith;
        }

        public void add(ShareWith add) {
            this.add = add;
        }

        public void revoke(ShareWith revoke) {
            this.revoke = revoke;
        }

        public void method(RestRequest.Method method) {
            this.method = method;
        }

        public ShareRequest build() {
            return new ShareRequest(this);
        }

        public void parseContent(XContentParser xContentParser, ResourcePluginInfo resourcePluginInfo) throws IOException {
            final List<String> allowedTypes = resourcePluginInfo.currentProtectedTypes();
            final Set<String> validAccessLevels = resourcePluginInfo.availableAccessLevels();

            // Create access level validator using the pre-built helper
            final RequestContentValidator.FieldValidator accessLevelValidator = RequestContentValidator.allowedValuesValidator(
                validAccessLevels,
                null
            );

            try (XContentParser parser = xContentParser) {
                XContentParser.Token token; // START_OBJECT
                while ((token = parser.nextToken()) != XContentParser.Token.END_OBJECT) {
                    if (token == XContentParser.Token.FIELD_NAME) {
                        String name = parser.currentName();
                        parser.nextToken();
                        switch (name) {
                            case "resource_id":
                                String resourceId = parser.text();
                                RequestContentValidator.validateSafeValue(
                                    "resource_id",
                                    resourceId,
                                    RequestContentValidator.MAX_STRING_LENGTH
                                );
                                this.resourceId(resourceId);
                                break;
                            case "resource_type":
                                String resourceType = parser.text();

                                // Validate type syntax + membership in dynamic protected-types list
                                RequestContentValidator.validateValueInSet(
                                    "resource_type",
                                    resourceType,
                                    RequestContentValidator.MAX_STRING_LENGTH,
                                    allowedTypes
                                );

                                // Resolve to index, using pluginInfo
                                String indexName = resourcePluginInfo.indexByType(resourceType);
                                if (indexName == null) {
                                    throw new IllegalArgumentException(
                                        "Invalid resource_type [" + resourceType + "]. Allowed types: " + String.join(", ", allowedTypes)
                                    );
                                }

                                this.resourceType(resourceType);
                                this.resourceIndex(resourcePluginInfo.indexByType(resourceType));
                                break;
                            case "share_with":
                                this.shareWith(ShareWith.fromXContent(parser, accessLevelValidator));
                                break;
                            case "add":
                                this.add(ShareWith.fromXContent(parser, accessLevelValidator));
                                break;
                            case "revoke":
                                this.revoke(ShareWith.fromXContent(parser, accessLevelValidator));
                                break;
                            case "general_access":
                                this.generalAccessPresent = true;
                                this.generalAccess = parser.currentToken() == XContentParser.Token.VALUE_NULL ? null : parser.text();
                                break;
                            default:
                                parser.skipChildren();
                        }
                    }
                }
            }
            rejectSharePermissionOnGeneralAccess(resourcePluginInfo);
        }

        /**
         * Rejects any general_access value whose resolved actions include share permission.
         * general_access is content access only — it must never grant policy-control (share) permission.
         */
        private void rejectSharePermissionOnGeneralAccess(ResourcePluginInfo resourcePluginInfo) {
            if (resourceType == null) return;
            // check top-level general_access (PATCH) and share_with.general_access (PUT)
            String putLevel = shareWith != null ? shareWith.getGeneralAccess() : null;
            for (String level : new String[] { generalAccess, putLevel }) {
                if (level != null) {
                    ShareRequest.rejectSharePermissionOnGeneralAccess(resourcePluginInfo, resourceType, level);
                }
            }
        }
    }

    /**
     * Rejects a general_access level of {@code resourceType} whose actions include share permission.
     *
     * @throws IllegalArgumentException if {@code level} includes share permission
     */
    public static void rejectSharePermissionOnGeneralAccess(ResourcePluginInfo resourcePluginInfo, String resourceType, String level) {
        if (resourcePluginInfo.flattenedForType(resourceType).resolve(Set.of(level)).contains(ShareAction.NAME)) {
            throw new IllegalArgumentException(
                "general_access level ['"
                    + level
                    + "'] includes share permission, which is not allowed. "
                    + "general_access controls content access only."
            );
        }
    }

}
