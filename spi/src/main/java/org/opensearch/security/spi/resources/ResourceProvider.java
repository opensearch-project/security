/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.spi.resources;

import java.util.function.Function;

/**
 * This record class represents a resource provider.
 * It holds information about the resource type, resource index name, and a resource parser.
 */
public interface ResourceProvider {

    String resourceType();

    String resourceIndexName();

    /**
     * Returns the name of the field representing the resource type in the resource document. A provider without one
     * must be the only provider on its resource index.
     *
     * @return the field name containing the resource type
     */
    default String typeField() {
        return null;
    }

    /**
     * Whether a document in {@link #resourceIndexName()} is of this provider's type. By default the document's
     * {@link #typeField()} must hold {@link #resourceType()}, and every document matches when there is no type field.
     *
     * @param fieldValue reads a document field by name, or {@code null} when the field is absent
     * @return whether the document is a resource of this type
     */
    default boolean matchesResource(Function<String, String> fieldValue) {
        String field = typeField();
        return field == null || resourceType().equals(fieldValue.apply(field));
    }

    /**
     * Returns the type of the parent resource, if any, for hierarchical resources.
     *
     * @return the parent resource type
     */
    default String parentType() {
        return null;
    }

    /**
     * Returns the name of the field representing the parent resource ID in the child resource document.
     *
     * <p>The sharing record follows this field on every write of the document, so a write that changes it moves the
     * resource, and a write without it removes the parent. A child inherits its parent's sharees, so a move changes who
     * can access the child. A provider MUST NOT let a caller change this field on an ordinary update: a move goes through
     * a path that authorizes the caller on the child and on the new parent.
     *
     * @return the field name containing the parent id
     */
    default String parentIdField() {
        return null;
    }

    /**
     * JSON pointer path (dot-notation is also accepted for backward compatibility) to the field
     * containing the resource owner's username on documents of this type. Used by the
     * {@code POST /_plugins/_security/api/resources/migrate} endpoint to attribute legacy docs
     * without requiring a single global {@code username_path} in the request payload.
     *
     * <p>When multiple providers register on the same resource index, each provider may declare a
     * type-specific path (for example, {@code monitor.user.name} and {@code workflow.user.name});
     * the migrate endpoint resolves the type first via {@link #typeField()} and then reads the
     * owner from the matching provider's path.
     *
     * <p>Returning {@code null} (the default) preserves the legacy behavior of falling back to the
     * request-level {@code username_path}.
     *
     * @return the JSON pointer path (with or without a leading {@code /}) or {@code null} if this
     *         provider does not declare a per-type owner path
     */
    default String ownerNamePath() {
        return null;
    }

    /**
     * JSON pointer path to the field containing the resource owner's backend roles on documents of
     * this type. See {@link #ownerNamePath()} for the resolution rules and fallback semantics.
     *
     * @return the JSON pointer path (with or without a leading {@code /}) or {@code null} if this
     *         provider does not declare a per-type backend-roles path
     */
    default String ownerBackendRolesPath() {
        return null;
    }

    /**
     * Field on documents of this type holding the set of workspace IDs the resource belongs to (a resource may belong
     * to multiple workspaces). Must be mapped as multi-valued {@code keyword}: the read path filters it in DLS with a
     * {@code terms} query, and the write path stores it on the sharing record for access-level resolution. Defaults to
     * {@code "workspaces"}; return {@code null} to opt out. A document without the field belongs to no workspace.
     *
     * <p><b>Trusted-write contract:</b> this field drives authorization, so a provider MUST NOT let a caller change it
     * on an ordinary update — membership changes on an existing resource go through a server-authorized
     * associate/dissociate path (else a user could add the resource to a workspace where they hold stronger access and
     * escalate). At create time it is owner-governed, but the backend must still validate the creator may add the
     * resource to each requested workspace. See {@link ResourceSharingExtension#resolveWorkspacesForUser} for the
     * matching contract on user membership.
     *
     * @return the field name containing the resource's workspace IDs (default {@code "workspaces"}), or
     *         {@code null} to opt out
     */
    default String workspacesField() {
        return "workspaces";
    }

}
