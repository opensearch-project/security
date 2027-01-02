/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.resources;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;
import java.util.stream.Collectors;

import com.google.common.collect.ImmutableSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.lucene.index.IndexableField;
import org.apache.lucene.util.BytesRef;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.index.engine.Engine;
import org.opensearch.security.securityconf.FlattenedActionGroups;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.ActionGroupsV7;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.spi.resources.GatingResourceResolver;
import org.opensearch.security.spi.resources.ResourceProvider;
import org.opensearch.security.spi.resources.ResourceSharingExtension;
import org.opensearch.security.spi.resources.client.ResourceSharingClient;
import org.opensearch.security.support.ConfigConstants;

/**
 * This class provides information about resource plugins and their associated resource providers and indices.
 * It follows the Singleton pattern to ensure that only one instance of the class exists.
 */
public class ResourcePluginInfo {

    private static final Logger log = LogManager.getLogger(ResourcePluginInfo.class);

    private ResourceSharingClient resourceAccessControlClient;

    private OpensearchDynamicSetting<List<String>> protectedTypesSetting;

    private final Set<ResourceSharingExtension> resourceSharingExtensions = new HashSet<>();

    // type <-> resource provider, for every type an extension registers
    private final Map<String, ResourceProvider> registeredTypeToProvider = new HashMap<>();

    // type <-> resource provider, for the protected types only
    private final Map<String, ResourceProvider> typeToProvider = new HashMap<>();

    // The protected types that typeToProvider was last built from, so a new registration keeps them
    private List<String> appliedProtectedTypes;

    // request type <-> resolver of the resource that governs access to requests of that type. Read on the privilege path,
    // more than once per request, so it is held in a concurrent map rather than behind the registration lock.
    private final Map<String, GatingResourceResolver> requestTypeToGatingResolver = new ConcurrentHashMap<>();

    // The value DocRequest.type() reports when a request does not declare one of its own
    private static final String DEFAULT_DOC_REQUEST_TYPE = "indices";

    // UI: access-level *names* per type
    private final Map<String, LinkedHashSet<String>> typeToAccessLevels = new HashMap<>();

    // AuthZ: resolved (flattened) groups per type
    private final Map<String, FlattenedActionGroups> typeToFlattened = new HashMap<>();

    // default access level per type (for migration)
    private final Map<String, String> typeToDefaultAccessLevel = new HashMap<>();

    // Read without the lock by every index and delete operation, so recomputed on change rather than per call
    private volatile RegistryView view = new RegistryView(Set.of(), Map.of(), Map.of());

    /**
     * The resource indices of the protected types, the providers of the protected types on each resource index, and the
     * providers of every registered type on each resource index.
     */
    private record RegistryView(Set<String> protectedIndices, Map<String, IndexProviders> providersByIndex, Map<
        String,
        IndexProviders> registeredProvidersByIndex) {
    }

    /** The providers on one resource index, and whether two of them read the same type field. */
    private record IndexProviders(List<ResourceProvider> providers, boolean sharedTypeField) {
        static IndexProviders of(List<ResourceProvider> providers) {
            Set<String> fields = new HashSet<>();
            boolean shared = false;
            for (ResourceProvider provider : providers) {
                String field = provider.typeField();
                if (field != null && !fields.add(field)) {
                    shared = true;
                    break;
                }
            }
            return new IndexProviders(List.copyOf(providers), shared);
        }
    }

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();    // make the updates/reads thread-safe

    public void setProtectedTypesSetting(OpensearchDynamicSetting<List<String>> protectedTypesSetting) {
        lock.writeLock().lock();
        try {
            this.protectedTypesSetting = protectedTypesSetting;
            refreshView(currentProtectedTypes());
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Rebuilds {@link #typeToProvider} from the registered providers and recomputes {@link #view}. Must be called with
     * the write lock held, so a reader cannot observe a view that disagrees with {@link #typeToProvider}.
     *
     * @param protectedTypes the types to treat as protected
     */
    private void refreshView(List<String> protectedTypes) {
        appliedProtectedTypes = protectedTypes;
        typeToProvider.clear();
        Map<String, List<ResourceProvider>> byIndex = new HashMap<>();
        Map<String, List<ResourceProvider>> registeredByIndex = new HashMap<>();
        Set<String> protectedIndices = new HashSet<>();
        for (ResourceProvider provider : registeredTypeToProvider.values()) {
            registeredByIndex.computeIfAbsent(provider.resourceIndexName(), index -> new ArrayList<>()).add(provider);
            if (protectedTypes != null && protectedTypes.contains(provider.resourceType())) {
                typeToProvider.put(provider.resourceType(), provider);
                byIndex.computeIfAbsent(provider.resourceIndexName(), index -> new ArrayList<>()).add(provider);
                protectedIndices.add(provider.resourceIndexName());
            }
        }
        view = new RegistryView(Set.copyOf(protectedIndices), indexProviders(byIndex), indexProviders(registeredByIndex));
    }

    private static Map<String, IndexProviders> indexProviders(Map<String, List<ResourceProvider>> byIndex) {
        Map<String, IndexProviders> providersByIndex = new HashMap<>();
        byIndex.forEach((index, providers) -> providersByIndex.put(index, IndexProviders.of(providers)));
        return Map.copyOf(providersByIndex);
    }

    public void setResourceSharingExtensions(Set<ResourceSharingExtension> extensions) {
        lock.writeLock().lock();
        try {
            if (protectedTypesSetting != null) {
                validateProtectedTypes(protectedTypesSetting.getDynamicSettingValue(), extensions);
            }
            validateTypeFields(extensions);
            resourceSharingExtensions.clear();
            registeredTypeToProvider.clear();
            requestTypeToGatingResolver.clear();

            // Providers may share a resource index, but must then agree on the workspaces field: DLS filters a single
            // field per index while ingestion uses each provider's declared field, so a disagreement would silently
            // mis-scope read visibility. Reject conflicting non-null declarations at registration.
            Map<String, String> indexToWorkspacesField = new HashMap<>();
            for (ResourceSharingExtension extension : extensions) {
                for (var rp : extension.getResourceProviders()) {
                    // Enforce resource-type unique-ness
                    if (registeredTypeToProvider.putIfAbsent(rp.resourceType(), rp) != null) {
                        throw new OpenSearchSecurityException(
                            String.format(
                                "Resource type [%s] is already registered. Please provide a different unique-name for the resource declared by %s.",
                                rp.resourceType(),
                                extension.getClass().getName()
                            )
                        );
                    }

                    String workspacesField = declaredWorkspacesField(rp);
                    if (workspacesField != null) {
                        String existing = indexToWorkspacesField.putIfAbsent(rp.resourceIndexName(), workspacesField);
                        if (existing != null && !existing.equals(workspacesField)) {
                            throw new OpenSearchSecurityException(
                                String.format(
                                    "Conflicting workspaces fields declared for resource index [%s]: [%s] and [%s]. All providers sharing"
                                        + " an index must declare the same workspaces field (or null to opt out).",
                                    rp.resourceIndexName(),
                                    existing,
                                    workspacesField
                                )
                            );
                        }
                    }
                }
            }
            registerGatingResolvers(extensions, registeredTypeToProvider.keySet());
            resourceSharingExtensions.addAll(extensions);
        } finally {
            // Also after a rejected registration, so the lock-free readers see the same providers as the locked ones
            refreshView(protectedTypesSetting != null ? currentProtectedTypes() : appliedProtectedTypes);
            lock.writeLock().unlock();
        }
    }

    /**
     * Registers the resolvers that name the resource governing access to a request, keyed by request type. A resolver is
     * rejected when its request type is already a registered resource type, since a request of a registered type is
     * authorized against that type directly and the resolver would never be consulted, and when two resolvers claim the
     * same request type.
     *
     * @param extensions    the extensions being registered
     * @param resourceTypes the resource types registered by those extensions
     */
    private void registerGatingResolvers(Set<ResourceSharingExtension> extensions, Set<String> resourceTypes) {
        for (ResourceSharingExtension extension : extensions) {
            for (var resolver : extension.getGatingResourceResolvers()) {
                // "indices" is what DocRequest.type() returns when a request does not override it, so a resolver claiming
                // it would be consulted for every such request in the cluster
                if (DEFAULT_DOC_REQUEST_TYPE.equals(resolver.requestType())) {
                    throw new OpenSearchSecurityException(
                        String.format(
                            "Request type [%s] declared by the gating resource resolver of %s is the default reported by"
                                + " requests that do not declare a type. A gated request must declare a type of its own.",
                            resolver.requestType(),
                            extension.getClass().getName()
                        )
                    );
                }
                if (resourceTypes.contains(resolver.requestType())) {
                    throw new OpenSearchSecurityException(
                        String.format(
                            "Request type [%s] declared by the gating resource resolver of %s is a registered resource type."
                                + " Requests of a registered type are authorized against that type directly.",
                            resolver.requestType(),
                            extension.getClass().getName()
                        )
                    );
                }
                GatingResourceResolver existing = requestTypeToGatingResolver.putIfAbsent(resolver.requestType(), resolver);
                if (existing != null) {
                    throw new OpenSearchSecurityException(
                        String.format(
                            "Request type [%s] already has a gating resource resolver. Please provide a different unique name for the"
                                + " request type declared by %s.",
                            resolver.requestType(),
                            extension.getClass().getName()
                        )
                    );
                }
            }
        }
    }

    /**
     * Returns the resolver of the resource that governs access to requests of the given type, if the plugin declared one.
     *
     * @param requestType the value a request reports as its type
     * @return the resolver, or null if requests of this type are authorized against the type and id they report
     */
    public GatingResourceResolver gatingResolver(String requestType) {
        return requestTypeToGatingResolver.get(requestType);
    }

    public void updateProtectedTypes(List<String> protectedTypes) {
        lock.writeLock().lock();
        try {
            validateProtectedTypes(protectedTypes, resourceSharingExtensions);
            refreshView(protectedTypes);
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Requires all or none of the registered resource types sharing an index to be protected.
     * Uses every extension, not the protection-filtered provider map, to detect omitted sibling types.
     */
    public void validateProtectedTypes(List<String> protectedTypes) {
        lock.readLock().lock();
        try {
            validateProtectedTypes(protectedTypes, resourceSharingExtensions);
        } finally {
            lock.readLock().unlock();
        }
    }

    /** Rejects a provider with no type field on an index that other providers share, since its documents cannot be told apart. */
    private static void validateTypeFields(Set<ResourceSharingExtension> extensions) {
        Map<String, Set<String>> typesByIndex = new TreeMap<>();
        Map<String, String> untypedByIndex = new HashMap<>();
        for (ResourceSharingExtension extension : extensions) {
            for (ResourceProvider provider : extension.getResourceProviders()) {
                typesByIndex.computeIfAbsent(provider.resourceIndexName(), index -> new TreeSet<>()).add(provider.resourceType());
                if (provider.typeField() == null) {
                    untypedByIndex.put(provider.resourceIndexName(), provider.resourceType());
                }
            }
        }
        for (var entry : untypedByIndex.entrySet()) {
            Set<String> types = typesByIndex.get(entry.getKey());
            if (types.size() > 1) {
                throw new OpenSearchSecurityException(
                    String.format(
                        "Resource type [%s] declares no typeField, but index [%s] holds resource types %s."
                            + " Types that share an index must each declare a typeField.",
                        entry.getValue(),
                        entry.getKey(),
                        types
                    )
                );
            }
        }
    }

    private static void validateProtectedTypes(List<String> protectedTypes, Set<ResourceSharingExtension> extensions) {
        if (protectedTypes == null || protectedTypes.isEmpty()) {
            return;
        }
        Set<String> selected = new HashSet<>(protectedTypes);
        Map<String, Set<String>> typesByIndex = new TreeMap<>();
        for (ResourceSharingExtension extension : extensions) {
            for (ResourceProvider provider : extension.getResourceProviders()) {
                typesByIndex.computeIfAbsent(provider.resourceIndexName(), index -> new TreeSet<>()).add(provider.resourceType());
            }
        }
        for (var entry : typesByIndex.entrySet()) {
            Set<String> types = entry.getValue();
            if (!Collections.disjoint(types, selected) && !selected.containsAll(types)) {
                Set<String> missing = new TreeSet<>(types);
                missing.removeAll(selected);
                throw new IllegalArgumentException(
                    "Setting ["
                        + ConfigConstants.OPENSEARCH_RESOURCE_SHARING_PROTECTED_TYPES
                        + "] must include all or none of the resource types "
                        + types
                        + " registered for index ["
                        + entry.getKey()
                        + "]; missing types: "
                        + missing
                );
            }
        }
    }

    /**
     * Extracts the value of a field from the Lucene document backing an {@link Engine.Index} operation.
     * <p>
     * This method iterates over all {@link IndexableField} instances with the given {@code fieldName} on the
     * root document of {@code indexOp}. It returns the first non-{@code null} value, preferring
     * {@link IndexableField#stringValue()} and falling back to decoding {@link IndexableField#binaryValue()}
     * as UTF-8 if present.
     *
     * @param fieldName the name of the field to extract from the index operation's root document; must not be {@code null}
     * @param indexOp   the index operation whose parsed document will be inspected; must not be {@code null}
     * @return the first non-{@code null} string or UTF-8-decoded binary value of the field, or {@code null} if no such value exists
     */
    public static String extractFieldFromIndexOp(String fieldName, Engine.Index indexOp) {
        for (IndexableField f : indexOp.parsedDoc().rootDoc().getFields(fieldName)) {
            String text = fieldText(f);
            if (text != null) {
                return text;
            }
        }
        return null;
    }

    /**
     * The value of one Lucene field of a parsed document as text: its string, its number, or its bytes as UTF-8. A point
     * field holds the value packed for range search, which is not text, so it gives {@code null}; the number then comes
     * from the doc values or the stored field of the same name. Numeric doc values hold the mapper's encoding, so only
     * integer types read back as written.
     */
    private static String fieldText(IndexableField f) {
        if (f.stringValue() != null) {
            return f.stringValue();
        }
        if (f.fieldType().pointDimensionCount() > 0) {
            return null;
        }
        if (f.numericValue() != null) {
            return f.numericValue().toString();
        }
        BytesRef bytes = f.binaryValue();
        return bytes == null ? null : bytes.utf8ToString();
    }

    /**
     * Extracts all values of a multi-valued field from the Lucene document backing an {@link Engine.Index} op,
     * for example the set of workspace IDs a resource belongs to (see {@link ResourceProvider#workspacesField()}). Unlike
     * {@link #extractFieldFromIndexOp} it collects every {@link IndexableField} for {@code fieldName}, which is how a
     * {@code keyword} array surfaces (one field per element). Indexed, stored and doc-values fields all surface.
     *
     * @param fieldName the multi-valued field to extract; must not be {@code null}
     * @param indexOp   the index op whose parsed document is inspected; must not be {@code null}
     * @return the field's values, or empty if none
     */
    public static Set<String> extractMultiValuedFieldFromIndexOp(String fieldName, Engine.Index indexOp) {
        Set<String> values = new HashSet<>();
        for (IndexableField f : indexOp.parsedDoc().rootDoc().getFields(fieldName)) {
            String text = fieldText(f);
            if (text != null) {
                values.add(text);
            }
        }
        return values;
    }

    /**
     * Resolves the provider of the document an index operation writes, or {@code null} if it is not a resource.
     * See {@link #resolveResourceProvider} for the rule.
     */
    public ResourceProvider getResourceProviderForIndexOp(String resourceIndex, Engine.Index indexOp) {
        return resolveResourceProvider(resourceIndex, field -> extractFieldFromIndexOp(field, indexOp));
    }

    /**
     * Resolves the provider of a document in {@code resourceIndex}: the one provider on the index whose
     * {@link ResourceProvider#matchesResource} accepts the document.
     *
     * @param resourceIndex the index holding the document
     * @param fieldValue    reads a document field by name, or {@code null} when absent
     * @return the provider, or {@code null} if no provider matches, or more than one does
     */
    public ResourceProvider resolveResourceProvider(String resourceIndex, Function<String, String> fieldValue) {
        IndexProviders candidates = view.providersByIndex().get(resourceIndex);
        if (candidates == null) {
            return null;
        }
        return resolveAmong(resourceIndex, candidates, fieldValue);
    }

    private static ResourceProvider resolveAmong(String resourceIndex, IndexProviders candidates, Function<String, String> fieldValue) {
        // Only shared type fields are worth caching: a lookup map costs more than reading two distinct fields
        Function<String, String> reader = candidates.sharedTypeField() ? readOnce(fieldValue) : fieldValue;
        ResourceProvider match = null;
        for (ResourceProvider provider : candidates.providers()) {
            if (!provider.matchesResource(reader)) {
                continue;
            }
            if (match != null) {
                log.warn(
                    "A document in index [{}] matches resource types [{}] and [{}]; it is not treated as a resource",
                    resourceIndex,
                    match.resourceType(),
                    provider.resourceType()
                );
                return null;
            }
            match = provider;
        }
        return match;
    }

    private static Function<String, String> readOnce(Function<String, String> fieldValue) {
        Map<String, String> read = new HashMap<>();
        // containsKey, not computeIfAbsent, so an absent field (null) is cached too
        return field -> {
            if (!read.containsKey(field)) {
                read.put(field, fieldValue.apply(field));
            }
            return read.get(field);
        };
    }

    /** Whether {@code resourceType} is listed in the protected-types setting. */
    public boolean isProtectedType(String resourceType) {
        List<String> protectedTypes = protectedTypesSetting == null ? null : protectedTypesSetting.getDynamicSettingValue();
        return resourceType != null && protectedTypes != null && protectedTypes.contains(resourceType);
    }

    public Set<ResourceSharingExtension> getResourceSharingExtensions() {
        return ImmutableSet.copyOf(resourceSharingExtensions);
    }

    /**
     * Aggregates {@link ResourceSharingExtension#resolveWorkspacesForUser} across every registered extension into a
     * single trusted set of workspace IDs for the user. Empty if no extension contributes any. Called on the DLS hot
     * path — each extension's implementation is required by contract to be I/O-free.
     *
     * @param user the authenticated user
     * @return the union of workspace IDs contributed by all registered extensions
     */
    public Set<String> resolveWorkspacesForUser(org.opensearch.security.user.User user) {
        lock.readLock().lock();
        try {
            if (resourceSharingExtensions.isEmpty()) {
                return java.util.Collections.emptySet();
            }
            Set<String> securityRoles = user.getSecurityRoles() == null ? java.util.Collections.emptySet() : user.getSecurityRoles();
            Set<String> backendRoles = user.getRoles() == null ? java.util.Collections.emptySet() : user.getRoles();
            Set<String> merged = new HashSet<>();
            for (ResourceSharingExtension extension : resourceSharingExtensions) {
                Set<String> contributed = extension.resolveWorkspacesForUser(user.getName(), securityRoles, backendRoles);
                if (contributed != null && !contributed.isEmpty()) {
                    merged.addAll(contributed);
                }
            }
            return merged;
        } finally {
            lock.readLock().unlock();
        }
    }

    public void setResourceSharingClient(ResourceSharingClient resourceAccessControlClient) {
        this.resourceAccessControlClient = resourceAccessControlClient;
    }

    public ResourceSharingClient getResourceAccessControlClient() {
        return resourceAccessControlClient;
    }

    /** Register/merge access-levels names for a given resource type. */
    public record ResourceDashboardInfo(String resourceType, Set<String> accessLevels // names only (for UI)
    ) implements ToXContentObject {
        @Override
        public XContentBuilder toXContent(XContentBuilder b, Params p) throws IOException {
            b.startObject();
            b.field("type", resourceType);
            b.field("access_levels", accessLevels == null ? Collections.emptyList() : accessLevels);
            return b.endObject();
        }
    }

    public void registerAccessLevels(
        String resourceType,
        SecurityDynamicConfiguration<ActionGroupsV7> accessLevels,
        String defaultAccessLevel
    ) {
        if (resourceType == null || accessLevels == null) return;
        lock.writeLock().lock();
        try {
            FlattenedActionGroups flattened = new FlattenedActionGroups(accessLevels);
            typeToFlattened.put(resourceType, flattened);
            typeToAccessLevels.computeIfAbsent(resourceType, k -> new LinkedHashSet<>())
                .addAll(accessLevels.getCEntries().keySet().stream().toList());
            if (defaultAccessLevel != null) {
                typeToDefaultAccessLevel.put(resourceType, defaultAccessLevel);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public FlattenedActionGroups flattenedForType(String resourceType) {
        lock.readLock().lock();
        try {
            return typeToFlattened.getOrDefault(resourceType, FlattenedActionGroups.EMPTY);
        } finally {
            lock.readLock().unlock();
        }
    }

    public String getDefaultAccessLevel(String resourceType) {
        lock.readLock().lock();
        try {
            return typeToDefaultAccessLevel.get(resourceType);
        } finally {
            lock.readLock().unlock();
        }
    }

    public ResourceProvider getResourceProvider(String type) {
        lock.readLock().lock();
        try {
            return typeToProvider.get(type);
        } finally {
            lock.readLock().unlock();
        }
    }

    public String indexByType(String type) {
        lock.readLock().lock();
        try {
            if (!typeToProvider.containsKey(type)) {
                return null;
            }
            return typeToProvider.get(type).resourceIndexName();
        } finally {
            lock.readLock().unlock();
        }
    }

    public String getParentIdField(String resourceType) {
        lock.readLock().lock();
        try {
            if (!typeToProvider.containsKey(resourceType)) {
                return null;
            }
            return typeToProvider.get(resourceType).parentIdField();
        } finally {
            lock.readLock().unlock();
        }
    }

    public String getParentType(String resourceType) {
        lock.readLock().lock();
        try {
            if (!typeToProvider.containsKey(resourceType)) {
                return null;
            }
            return typeToProvider.get(resourceType).parentType();
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Returns the workspaces field for the given resource index, or {@code null} if no provider on that index
     * declares one. Providers sharing an index are required to agree on this field — conflicting non-blank
     * declarations are rejected at registration (see {@link #setResourceSharingExtensions}) — so the value is
     * unambiguous regardless of map iteration order. A {@code null} or blank {@link ResourceProvider#workspacesField()}
     * is treated as undeclared.
     */
    public String workspacesFieldForIndex(String index) {
        lock.readLock().lock();
        try {
            for (ResourceProvider provider : typeToProvider.values()) {
                String workspacesField = declaredWorkspacesField(provider);
                if (provider.resourceIndexName().equals(index) && workspacesField != null) {
                    return workspacesField;
                }
            }
            return null;
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * The provider-declared workspaces field, or {@code null} when the provider opts out with {@code null} or a blank
     * name. Callers use this so a missing or whitespace-only field never becomes a DLS clause or a document lookup.
     *
     * @param provider the resource provider, or {@code null}
     * @return the non-blank field name, or {@code null} if workspace filtering is not declared
     */
    public static String declaredWorkspacesField(ResourceProvider provider) {
        if (provider == null) {
            return null;
        }
        String field = provider.workspacesField();
        return field == null || field.isBlank() ? null : field;
    }

    public Set<ResourceDashboardInfo> getResourceTypes() {
        lock.readLock().lock();
        try {
            return typeToProvider.keySet()
                .stream()
                .map(
                    s -> new ResourceDashboardInfo(
                        s,
                        Collections.unmodifiableSet(typeToAccessLevels.getOrDefault(s, new LinkedHashSet<>()))
                    )
                )
                .collect(Collectors.toCollection(LinkedHashSet::new));
        } finally {
            lock.readLock().unlock();
        }
    }

    /** The resource types that extensions register, protected or not. */
    public Set<String> registeredTypes() {
        lock.readLock().lock();
        try {
            return Set.copyOf(registeredTypeToProvider.keySet());
        } finally {
            lock.readLock().unlock();
        }
    }

    /** The provider of a registered resource type, protected or not, or {@code null}. */
    public ResourceProvider getRegisteredProvider(String resourceType) {
        lock.readLock().lock();
        try {
            return registeredTypeToProvider.get(resourceType);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * As {@link #resolveResourceProvider}, over every registered provider of the index, protected or not. The migrate API
     * uses it so that a type can be migrated before it is protected.
     */
    public ResourceProvider resolveRegisteredProvider(String resourceIndex, Function<String, String> fieldValue) {
        IndexProviders candidates = view.registeredProvidersByIndex().get(resourceIndex);
        return candidates == null ? null : resolveAmong(resourceIndex, candidates, fieldValue);
    }

    /**
     * The resource indices of every registered type, protected or not. The index listener is attached to these, and they
     * are system indices, so a type that becomes protected later already has the listener on its index.
     */
    public Set<String> getResourceIndices() {
        lock.readLock().lock();
        try {
            return registeredTypeToProvider.values().stream().map(ResourceProvider::resourceIndexName).collect(Collectors.toSet());
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * The resource indices of the currently protected types, as an immutable view. Consulted on every index and
     * delete operation in the cluster, so it is not recomputed per call.
     */
    public Set<String> getResourceIndicesForProtectedTypes() {
        return view.protectedIndices();
    }

    /** The types currently listed as protected, or null before the setting is wired. */
    public List<String> currentProtectedTypes() {
        lock.readLock().lock();
        try {
            return protectedTypesSetting == null ? null : protectedTypesSetting.getDynamicSettingValue();
        } finally {
            lock.readLock().unlock();
        }
    }

    public Set<String> availableAccessLevels() {
        lock.readLock().lock();
        try {
            return typeToAccessLevels.values().stream().flatMap(Set::stream).collect(Collectors.toCollection(LinkedHashSet::new));
        } finally {
            lock.readLock().unlock();
        }
    }

}
