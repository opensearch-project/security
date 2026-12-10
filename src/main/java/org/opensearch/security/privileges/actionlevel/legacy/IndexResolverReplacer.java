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

package org.opensearch.security.privileges.actionlevel.legacy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SortedMap;
import java.util.function.Supplier;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Collectors;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.IndicesRequest;
import org.opensearch.action.IndicesRequest.Replaceable;
import org.opensearch.action.OriginalIndices;
import org.opensearch.action.admin.cluster.snapshots.restore.RestoreSnapshotRequest;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest.AliasActions;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.datastream.CreateDataStreamAction;
import org.opensearch.action.admin.indices.mapping.put.PutMappingRequest;
import org.opensearch.action.admin.indices.resolve.ResolveIndexAction;
import org.opensearch.action.admin.indices.rollover.RolloverRequest;
import org.opensearch.action.admin.indices.shrink.ResizeRequest;
import org.opensearch.action.admin.indices.template.put.PutComponentTemplateAction;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkShardRequest;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.fieldcaps.FieldCapabilitiesIndexRequest;
import org.opensearch.action.fieldcaps.FieldCapabilitiesRequest;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetRequest.Item;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.main.MainRequest;
import org.opensearch.action.search.ClearScrollRequest;
import org.opensearch.action.search.MultiSearchRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchScrollRequest;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.action.support.nodes.BaseNodesRequest;
import org.opensearch.action.support.replication.ReplicationRequest;
import org.opensearch.action.support.single.shard.SingleShardRequest;
import org.opensearch.action.termvectors.MultiTermVectorsRequest;
import org.opensearch.action.termvectors.TermVectorsRequest;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.IndexAbstraction;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.util.IndexUtils;
import org.opensearch.core.index.Index;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.reindex.ReindexRequest;
import org.opensearch.security.OpenSearchSecurityPlugin;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluator;
import org.opensearch.security.support.SnapshotRestoreHelper;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.snapshots.SnapshotInfo;
import org.opensearch.transport.RemoteClusterService;
import org.opensearch.transport.TransportRequest;

import static org.opensearch.cluster.metadata.IndexAbstraction.Type.ALIAS;

/**
 * Moved from https://github.com/opensearch-project/security/blob/a41bd035dad0c522f9218fce81b105a1cbaf2714/src/main/java/org/opensearch/security/resolver/IndexResolverReplacer.java
 *
 * @deprecated This is only used for the legacy privilege evaluation; new code should use ResolvedIndices from ActionRequestMetadata
 */
@Deprecated
public class IndexResolverReplacer {

    private static final Set<String> NULL_SET = new HashSet<>(Collections.singleton(null));
    private final Logger log = LogManager.getLogger(this.getClass());
    private final IndexNameExpressionResolver resolver;
    private final Supplier<ClusterState> clusterStateSupplier;
    private final Supplier<Boolean> isLocalNodeElectedClusterManager;
    private volatile boolean respectRequestIndicesOptions = false;

    public IndexResolverReplacer(
        IndexNameExpressionResolver resolver,
        Supplier<ClusterState> clusterStateSupplier,
        Supplier<Boolean> isLocalNodeElectedClusterManager
    ) {
        this.resolver = resolver;
        this.clusterStateSupplier = clusterStateSupplier;
        this.isLocalNodeElectedClusterManager = isLocalNodeElectedClusterManager;
    }

    private static boolean isAllWithNoRemote(final String... requestedPatterns) {

        final List<String> patterns = requestedPatterns == null ? null : Arrays.asList(requestedPatterns);

        if (IndexNameExpressionResolver.isAllIndices(patterns)) {
            return true;
        }

        if (patterns.size() == 1 && patterns.contains("*")) {
            return true;
        }

        if (new HashSet<String>(patterns).equals(NULL_SET)) {
            return true;
        }

        return false;
    }

    private static boolean isLocalAll(String... requestedPatterns) {
        return isLocalAll(requestedPatterns == null ? null : Arrays.asList(requestedPatterns));
    }

    private static boolean isLocalAll(Collection<String> patterns) {
        if (IndexNameExpressionResolver.isAllIndices(patterns)) {
            return true;
        }

        if (patterns.contains("_all")) {
            return true;
        }

        if (new HashSet<String>(patterns).equals(NULL_SET)) {
            return true;
        }

        return false;
    }

    private class ResolvedIndicesProvider implements IndicesProvider {
        private final ImmutableSet.Builder<String> aliases;
        private final ImmutableSet.Builder<String> allIndices;
        private final ImmutableSet.Builder<String> originalRequested;
        private final ImmutableSet.Builder<String> remoteIndices;
        private final HashMap<String, OriginalIndices> remoteIndicesAsMap = new HashMap<>();
        // set of previously resolved index requests to avoid resolving
        // the same index more than once while processing bulk requests
        private final Set<AlreadyResolvedKey> alreadyResolved;
        private final String name;
        // The request whose action reports the indices of other clusters it names (or null): see resolveRequest.
        private final Object remoteIndicesDeclaredBy;

        private final class AlreadyResolvedKey {

            private final IndicesOptions indicesOptions;

            private final boolean enableCrossClusterResolution;

            private final String[] original;

            private AlreadyResolvedKey(final IndicesOptions indicesOptions, final boolean enableCrossClusterResolution) {
                this(indicesOptions, enableCrossClusterResolution, null);
            }

            private AlreadyResolvedKey(
                final IndicesOptions indicesOptions,
                final boolean enableCrossClusterResolution,
                final String[] original
            ) {
                this.indicesOptions = indicesOptions;
                this.enableCrossClusterResolution = enableCrossClusterResolution;
                this.original = original;
            }

            @Override
            public boolean equals(Object o) {
                if (this == o) return true;
                if (o == null || getClass() != o.getClass()) return false;
                AlreadyResolvedKey that = (AlreadyResolvedKey) o;
                return enableCrossClusterResolution == that.enableCrossClusterResolution
                    && Objects.equals(indicesOptions, that.indicesOptions)
                    && Arrays.equals(original, that.original);
            }

            @Override
            public int hashCode() {
                int result = Objects.hash(indicesOptions, enableCrossClusterResolution);
                result = 31 * result + Arrays.hashCode(original);
                return result;
            }
        }

        ResolvedIndicesProvider(Object request) {
            this(request, false);
        }

        ResolvedIndicesProvider(Object request, boolean remoteIndicesDeclared) {
            remoteIndicesDeclaredBy = remoteIndicesDeclared ? request : null;
            aliases = ImmutableSet.builder();
            allIndices = ImmutableSet.builder();
            originalRequested = ImmutableSet.builder();
            remoteIndices = ImmutableSet.builder();
            alreadyResolved = new HashSet<>();
            name = request.getClass().getSimpleName();
        }

        private void resolveIndexPatterns(
            final String name,
            final IndicesOptions indicesOptions,
            final boolean enableCrossClusterResolution,
            final String[] original
        ) {
            final boolean isTraceEnabled = log.isTraceEnabled();
            if (isTraceEnabled) {
                log.trace("resolve requestedPatterns: " + Arrays.toString(original));
            }

            if (isAllWithNoRemote(original)) {
                if (isTraceEnabled) {
                    log.trace(Arrays.toString(original) + " is an ALL pattern without any remote indices");
                }
                resolveToLocalAll();
                return;
            }

            Set<String> remoteIndices;
            Map<String, OriginalIndices> remoteIndicesAsMap;
            final List<String> localRequestedPatterns = new ArrayList<>(Arrays.asList(original));

            final RemoteClusterService remoteClusterService = OpenSearchSecurityPlugin.GuiceHolder.getRemoteClusterService();

            if (remoteClusterService != null && remoteClusterService.isCrossClusterSearchEnabled() && enableCrossClusterResolution) {
                remoteIndices = new HashSet<>();
                final Map<String, OriginalIndices> remoteClusterIndices = OpenSearchSecurityPlugin.GuiceHolder.getRemoteClusterService()
                    .groupIndices(indicesOptions, original, idx -> resolver.hasIndexAbstraction(idx, clusterStateSupplier.get()));
                remoteClusterIndices.remove(RemoteClusterService.LOCAL_CLUSTER_GROUP_KEY);
                remoteIndicesAsMap = remoteClusterIndices;
                final Set<String> remoteClusters = remoteClusterIndices.keySet();
                for (String remoteCluster : remoteClusters) {
                    for (String remoteIndex : remoteClusterIndices.get(remoteCluster).indices()) {
                        remoteIndices.add(RemoteClusterService.buildRemoteIndexName(remoteCluster, remoteIndex));
                    }
                }

                final Iterator<String> iterator = localRequestedPatterns.iterator();
                while (iterator.hasNext()) {
                    final String[] split = iterator.next().split(String.valueOf(RemoteClusterService.REMOTE_CLUSTER_INDEX_SEPARATOR), 2);
                    final WildcardMatcher matcher = WildcardMatcher.from(split[0]);
                    if (split.length > 1 && matcher.matchAny(remoteClusters)) {
                        iterator.remove();
                    }
                }

                if (isTraceEnabled) {
                    log.trace(
                        "CCS is enabled, we found this local patterns "
                            + localRequestedPatterns
                            + " and this remote patterns: "
                            + remoteIndices
                    );
                }

            } else {
                remoteIndices = Collections.emptySet();
                remoteIndicesAsMap = Collections.emptyMap();
            }

            final Collection<String> matchingAliases;
            Collection<String> matchingAllIndices;
            Collection<String> matchingDataStreams = null;

            if (isLocalAll(original)) {
                if (isTraceEnabled) {
                    log.trace(Arrays.toString(original) + " is an LOCAL ALL pattern");
                }
                matchingAliases = Resolved.All_SET;
                matchingAllIndices = Resolved.All_SET;

            } else if (!remoteIndices.isEmpty() && localRequestedPatterns.isEmpty()) {
                if (isTraceEnabled) {
                    log.trace(Arrays.toString(original) + " is an LOCAL EMPTY request");
                }
                matchingAllIndices = Collections.emptySet();
                matchingAliases = Collections.emptySet();
            }

            else {
                final ClusterState state = clusterStateSupplier.get();
                final Set<String> dateResolvedLocalRequestedPatterns = localRequestedPatterns.stream()
                    .map(resolver::resolveDateMathExpression)
                    .collect(Collectors.toSet());
                // fill matchingAliases
                final SortedMap<String, IndexAbstraction> lookup = state.metadata().getIndicesLookup();
                matchingAliases = resolveMatchingAliases(lookup, dateResolvedLocalRequestedPatterns);

                final boolean isDebugEnabled = log.isDebugEnabled();
                try {
                    matchingAllIndices = Arrays.asList(
                        resolver.concreteIndexNames(state, indicesOptions, localRequestedPatterns.toArray(new String[0]))
                    );
                    matchingDataStreams = resolver.dataStreamNames(state, indicesOptions, localRequestedPatterns.toArray(new String[0]));

                    if (isDebugEnabled) {
                        log.debug(
                            "Resolved pattern {} to indices: {} and data-streams: {}",
                            localRequestedPatterns,
                            matchingAllIndices,
                            matchingDataStreams
                        );
                    }
                } catch (IndexNotFoundException e1) {
                    if (isDebugEnabled) {
                        log.debug("No such indices for pattern {}, use raw value", localRequestedPatterns);
                    }

                    matchingAllIndices = dateResolvedLocalRequestedPatterns;
                }
            }

            if (matchingDataStreams == null || matchingDataStreams.size() == 0) {
                matchingDataStreams = Arrays.asList(NOOP);
            }

            if (isTraceEnabled) {
                log.trace(
                    "Resolved patterns {} for {} ({}) to [aliases {}, allIndices {}, dataStreams {}, originalRequested{}, remote indices {}]",
                    original,
                    name,
                    this.name,
                    matchingAliases,
                    matchingAllIndices,
                    matchingDataStreams,
                    Arrays.toString(original),
                    remoteIndices
                );
            }

            resolveTo(matchingAliases, matchingAllIndices, matchingDataStreams, original, remoteIndices, remoteIndicesAsMap);
        }

        private void resolveToLocalAll() {
            aliases.add(Resolved.ANY);
            allIndices.add(Resolved.ANY);
            originalRequested.add(Resolved.ANY);
        }

        private void resolveTo(
            Iterable<String> matchingAliases,
            Iterable<String> matchingAllIndices,
            Iterable<String> matchingDataStreams,
            String[] original,
            Iterable<String> remoteIndices,
            Map<String, OriginalIndices> remoteIndicesAsMap
        ) {
            aliases.addAll(matchingAliases);
            allIndices.addAll(matchingAllIndices);
            allIndices.addAll(matchingDataStreams);
            originalRequested.add(original);
            this.remoteIndices.addAll(remoteIndices);
            this.remoteIndicesAsMap.putAll(remoteIndicesAsMap);
        }

        @Override
        public String[] provide(String[] original, Object localRequest, boolean supportsReplace) {
            final IndicesOptions indicesOptions = indicesOptionsFrom(localRequest);
            final boolean enableCrossClusterResolution = localRequest instanceof FieldCapabilitiesRequest
                || localRequest instanceof SearchRequest
                || localRequest instanceof ResolveIndexAction.Request
                || (remoteIndicesDeclaredBy != null && localRequest == remoteIndicesDeclaredBy);
            // skip the whole thing if we have seen this exact resolveIndexPatterns request
            final AlreadyResolvedKey alreadyResolvedKey;
            if (original != null) {
                alreadyResolvedKey = new AlreadyResolvedKey(indicesOptions, enableCrossClusterResolution, original);
            } else {
                alreadyResolvedKey = new AlreadyResolvedKey(indicesOptions, enableCrossClusterResolution);
            }
            if (alreadyResolved.add(alreadyResolvedKey)) {
                resolveIndexPatterns(localRequest.getClass().getSimpleName(), indicesOptions, enableCrossClusterResolution, original);
            }
            return IndicesProvider.NOOP;
        }

        Resolved resolved(IndicesOptions indicesOptions) {
            final Resolved resolved = alreadyResolved.isEmpty()
                ? Resolved._LOCAL_ALL
                : new Resolved(
                    aliases.build(),
                    allIndices.build(),
                    originalRequested.build(),
                    remoteIndices.build(),
                    remoteIndicesAsMap,
                    indicesOptions
                );

            if (log.isTraceEnabled()) {
                log.trace("Finally resolved for {}: {}", name, resolved);
            }

            return resolved;
        }
    }

    /**
     * Resolves the set of aliases matching the given (already date-math-resolved) patterns.
     *
     * The indices lookup ({@link org.opensearch.cluster.metadata.Metadata#getIndicesLookup()}) is a natural-ordering
     * {@code TreeMap}. For exact names and simple prefix patterns ({@code "foo*"}) we can answer from a point lookup or a
     * bounded {@code subMap} range instead of streaming and wildcard-matching the entire lookup (which can hold hundreds
     * of thousands of abstractions). Any pattern that is not exact or a simple prefix (question marks, embedded stars,
     * regex, etc.) forces the original full-scan path, so the result set is always identical to the legacy behavior.
     *
     * @param lookup the cluster indices lookup, sorted with natural String ordering
     * @param dateResolvedLocalRequestedPatterns the requested patterns after date-math resolution
     * @return the names of all aliases matching any of the patterns
     */
    static Set<String> resolveMatchingAliases(SortedMap<String, IndexAbstraction> lookup, Set<String> dateResolvedLocalRequestedPatterns) {
        boolean canUseBoundedLookup = true;
        for (String pattern : dateResolvedLocalRequestedPatterns) {
            if (WildcardMatcher.isExact(pattern) == false && isSimplePrefixPattern(pattern) == false) {
                canUseBoundedLookup = false;
                break;
            }
        }

        if (canUseBoundedLookup) {
            final Set<String> matchingAliases = new HashSet<>();
            for (String pattern : dateResolvedLocalRequestedPatterns) {
                if (WildcardMatcher.isExact(pattern)) {
                    // Exact name: a single point lookup, keep it only if it is actually an alias. A null pattern is
                    // treated as WildcardMatcher.NONE by the full-scan path (matches nothing) and would NPE on the
                    // natural-ordering TreeMap#get, so it is skipped to preserve identical semantics.
                    if (pattern == null) {
                        continue;
                    }
                    final IndexAbstraction indexAbstraction = lookup.get(pattern);
                    if (indexAbstraction != null && indexAbstraction.getType() == ALIAS) {
                        matchingAliases.add(pattern);
                    }
                } else {
                    // Simple prefix "p*": PrefixMatcher matches via literal String.startsWith(prefix), so the matching
                    // keys are exactly the range [prefix, prefixUpperBound). Note trailing "*" means zero-or-more, so
                    // the prefix itself (e.g. "foo" for "foo*") is included because it is the inclusive lower bound.
                    final String prefix = pattern.substring(0, pattern.length() - 1);
                    final SortedMap<String, IndexAbstraction> range;
                    final String upperBound = incrementForUpperBound(prefix);
                    if (upperBound == null) {
                        // prefix consists entirely of Character.MAX_VALUE; there is no strictly-greater bound, so every
                        // key >= prefix is a candidate.
                        range = lookup.tailMap(prefix);
                    } else {
                        range = lookup.subMap(prefix, upperBound);
                    }
                    for (Map.Entry<String, IndexAbstraction> entry : range.entrySet()) {
                        if (entry.getValue().getType() == ALIAS) {
                            matchingAliases.add(entry.getKey());
                        }
                    }
                }
            }
            return matchingAliases;
        }

        // Fallback: complex patterns (embedded/multiple stars, "?", regex) require the original full scan.
        final WildcardMatcher dateResolvedMatcher = WildcardMatcher.from(dateResolvedLocalRequestedPatterns);
        return lookup.entrySet()
            .stream()
            .filter(e -> e.getValue().getType() == ALIAS)
            .map(Map.Entry::getKey)
            .filter(dateResolvedMatcher)
            .collect(Collectors.toSet());
    }

    /**
     * Returns true only for a pattern of the form {@code "prefix*"} where the trailing {@code *} is the ONLY special
     * character. This mirrors {@link WildcardMatcher#from(String)} routing such patterns to a literal-{@code startsWith}
     * {@code PrefixMatcher}: no {@code ?}, no additional {@code *}, and not a {@code /regex/}. Any other pattern must go
     * through the full-scan fallback. A bare {@code "*"} is excluded (length must be &gt; 1), so the prefix is never empty.
     */
    static boolean isSimplePrefixPattern(String pattern) {
        if (pattern == null || pattern.length() <= 1) {
            return false;
        }
        if (pattern.startsWith("/") && pattern.endsWith("/")) {
            return false;
        }
        if (pattern.indexOf('?') != -1) {
            return false;
        }
        // The single '*' must be the final character (and thus the only '*').
        return pattern.indexOf('*') == pattern.length() - 1;
    }

    /**
     * Computes the exclusive upper bound for a {@code subMap} range covering all strings that start with {@code prefix},
     * by incrementing the last character that is not {@link Character#MAX_VALUE} and truncating after it. Returns
     * {@code null} when the prefix is composed entirely of {@code Character.MAX_VALUE} code units, in which case no
     * strictly-greater bound exists and callers must use {@code tailMap(prefix)} instead. {@code prefix} is guaranteed
     * non-empty by {@link #isSimplePrefixPattern(String)}.
     */
    static String incrementForUpperBound(String prefix) {
        final char[] chars = prefix.toCharArray();
        for (int i = chars.length - 1; i >= 0; i--) {
            if (chars[i] != Character.MAX_VALUE) {
                chars[i]++;
                return new String(chars, 0, i + 1);
            }
        }
        return null;
    }

    // dnfof
    public boolean replace(final TransportRequest request, boolean retainMode, String... replacements) {
        return replace(request, retainMode, false, replacements);
    }

    /**
     * As {@link #replace(TransportRequest, boolean, String...)}; {@code remoteIndicesDeclared} as for
     * {@link #resolveRequest(Object, boolean)}, so that the names of other clusters are retained.
     */
    public boolean replace(final TransportRequest request, boolean retainMode, boolean remoteIndicesDeclared, String... replacements) {
        return getOrReplaceAllIndices(request, new IndicesProvider() {

            @Override
            public String[] provide(String[] original, Object localRequest, boolean supportsReplace) {
                if (supportsReplace) {
                    if (retainMode && !isAllWithNoRemote(original)) {
                        final Resolved resolved = resolveRequest(localRequest, remoteIndicesDeclared && localRequest == request);
                        final List<String> retained = WildcardMatcher.from(resolved.getAllIndices())
                            .getMatchAny(replacements, Collectors.toList());
                        retained.addAll(resolved.getRemoteIndices());
                        return retained.toArray(new String[0]);
                    }
                    return replacements;
                } else {
                    return NOOP;
                }
            }
        }, false);
    }

    public boolean replace(final TransportRequest request, boolean retainMode, Collection<String> replacements) {
        return replace(request, retainMode, false, replacements);
    }

    public boolean replace(
        final TransportRequest request,
        boolean retainMode,
        boolean remoteIndicesDeclared,
        Collection<String> replacements
    ) {
        return replace(request, retainMode, remoteIndicesDeclared, replacements.toArray(new String[replacements.size()]));
    }

    public Resolved resolveRequest(final Object request) {
        return resolveRequest(request, false);
    }

    /**
     * As {@link #resolveRequest(Object)}. {@code remoteIndicesDeclared}: the action of {@code request} reports, through
     * core's {@code TransportIndicesResolvingAction}, that the request names indices of other clusters
     * ({@code remote:index}). Its names of other clusters
     * then resolve as remote, as for a search: they are not checked here, and the remote cluster checks them.
     */
    public Resolved resolveRequest(final Object request, boolean remoteIndicesDeclared) {
        if (log.isDebugEnabled()) {
            log.debug("Resolve aliases, indices and types from {}", request.getClass().getSimpleName());
        }

        final ResolvedIndicesProvider resolvedIndicesProvider = new ResolvedIndicesProvider(request, remoteIndicesDeclared);

        getOrReplaceAllIndices(request, resolvedIndicesProvider, false);

        return resolvedIndicesProvider.resolved(indicesOptionsFrom(request));
    }

    public final static class Resolved {
        private static final String ANY = "*";
        private static final ImmutableSet<String> All_SET = ImmutableSet.of(ANY);
        private static final Set<String> types = All_SET;
        public static final Resolved _LOCAL_ALL = new Resolved(
            All_SET,
            All_SET,
            All_SET,
            ImmutableSet.of(),
            ImmutableMap.of(),
            SearchRequest.DEFAULT_INDICES_OPTIONS
        );

        private static final IndicesOptions EXACT_INDEX_OPTIONS = new IndicesOptions(
            EnumSet.of(IndicesOptions.Option.FORBID_ALIASES_TO_MULTIPLE_INDICES),
            EnumSet.noneOf(IndicesOptions.WildcardStates.class)
        );

        private final Set<String> aliases;
        private final Set<String> allIndices;
        private final Set<String> originalRequested;
        private final Set<String> remoteIndices;
        private final Map<String, OriginalIndices> remoteIndicesAsMap;
        private final boolean isLocalAll;
        private final IndicesOptions indicesOptions;

        public Resolved(
            final ImmutableSet<String> aliases,
            final ImmutableSet<String> allIndices,
            final ImmutableSet<String> originalRequested,
            final ImmutableSet<String> remoteIndices,
            Map<String, OriginalIndices> remoteIndicesAsMap,
            IndicesOptions indicesOptions
        ) {
            this.aliases = aliases;
            this.allIndices = allIndices;
            this.originalRequested = originalRequested;
            this.remoteIndices = remoteIndices;
            this.remoteIndicesAsMap = remoteIndicesAsMap;
            this.isLocalAll = IndexResolverReplacer.isLocalAll(originalRequested.toArray(new String[0]))
                || (aliases.contains("*") && allIndices.contains("*"));
            this.indicesOptions = indicesOptions;
        }

        public boolean isLocalAll() {
            return isLocalAll;
        }

        public Set<String> getAliases() {
            return aliases;
        }

        public Set<String> getAllIndices() {
            return allIndices;
        }

        public Set<String> getOriginalRequested() {
            return originalRequested;
        }

        public Set<String> getAllIndicesResolved(ClusterService clusterService, IndexNameExpressionResolver resolver) {
            return getAllIndicesResolved(clusterService::state, resolver);
        }

        public Set<String> getAllIndicesResolved(Supplier<ClusterState> clusterStateSupplier, IndexNameExpressionResolver resolver) {
            if (isLocalAll) {
                return new HashSet<>(Arrays.asList(resolver.concreteIndexNames(clusterStateSupplier.get(), indicesOptions, "*")));
            } else {
                return allIndices;
            }
        }

        public boolean isAllIndicesEmpty() {
            return allIndices.isEmpty();
        }

        public Set<String> getTypes() {
            return types;
        }

        public Set<String> getRemoteIndices() {
            return remoteIndices;
        }

        public ResolvedIndices toResolvedIndices(PrivilegesEvaluationContext context) {
            return this.toResolvedIndices(context::clusterState, context.getIndexNameExpressionResolver());
        }

        public ResolvedIndices toResolvedIndices(Supplier<ClusterState> clusterStateSupplier, IndexNameExpressionResolver resolver) {
            if (isLocalAll) {
                return ResolvedIndices.of(getAllIndicesResolved(clusterStateSupplier, resolver)).withRemoteIndices(remoteIndicesAsMap);
            } else {
                return ResolvedIndices.of(allIndices).withRemoteIndices(remoteIndicesAsMap);
            }
        }

        @Override
        public String toString() {
            return "Resolved [aliases="
                + aliases
                + ", allIndices="
                + allIndices
                + ", types="
                + types
                + ", originalRequested="
                + originalRequested
                + ", remoteIndices="
                + remoteIndices
                + "]";
        }

        @Override
        public int hashCode() {
            final int prime = 31;
            int result = 1;
            result = prime * result + ((aliases == null) ? 0 : aliases.hashCode());
            result = prime * result + ((allIndices == null) ? 0 : allIndices.hashCode());
            result = prime * result + ((originalRequested == null) ? 0 : originalRequested.hashCode());
            result = prime * result + ((remoteIndices == null) ? 0 : remoteIndices.hashCode());
            return result;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) return true;
            if (obj == null) return false;
            if (getClass() != obj.getClass()) return false;
            Resolved other = (Resolved) obj;
            if (aliases == null) {
                if (other.aliases != null) return false;
            } else if (!aliases.equals(other.aliases)) return false;
            if (allIndices == null) {
                if (other.allIndices != null) return false;
            } else if (!allIndices.equals(other.allIndices)) return false;
            if (originalRequested == null) {
                if (other.originalRequested != null) return false;
            } else if (!originalRequested.equals(other.originalRequested)) return false;
            if (remoteIndices == null) {
                if (other.remoteIndices != null) return false;
            } else if (!remoteIndices.equals(other.remoteIndices)) return false;
            return true;
        }

        public static Resolved ofIndex(String index) {
            ImmutableSet<String> indexSet = ImmutableSet.of(index);
            return new Resolved(ImmutableSet.of(), indexSet, indexSet, ImmutableSet.of(), ImmutableMap.of(), EXACT_INDEX_OPTIONS);
        }
    }

    private List<String> renamedIndices(final RestoreSnapshotRequest request, final List<String> filteredIndices) {
        try {
            final List<String> renamedIndices = new ArrayList<>();
            for (final String index : filteredIndices) {
                String renamedIndex = index;
                if (request.renameReplacement() != null && request.renamePattern() != null) {
                    renamedIndex = index.replaceAll(request.renamePattern(), request.renameReplacement());
                }
                renamedIndices.add(renamedIndex);
            }
            return renamedIndices;
        } catch (PatternSyntaxException e) {
            log.error("Unable to parse the regular expression denoted in 'rename_pattern'. Please correct the pattern an try again.");
            throw e;
        }
    }

    // --

    @FunctionalInterface
    public interface IndicesProvider {
        public static final String[] NOOP = new String[0];

        String[] provide(String[] original, Object request, boolean supportsReplace);
    }

    private boolean checkIndices(Object request, String[] indices, boolean needsToBeSizeOne, boolean allowEmpty) {

        if (indices == IndicesProvider.NOOP) {
            return false;
        }

        final boolean isTraceEnabled = log.isTraceEnabled();
        if (!allowEmpty && (indices == null || indices.length == 0)) {
            if (isTraceEnabled && request != null) {
                log.trace("Null or empty indices for " + request.getClass().getName());
            }
            return false;
        }

        if (!allowEmpty && needsToBeSizeOne && indices.length != 1) {
            if (isTraceEnabled && request != null) {
                log.trace("To much indices for " + request.getClass().getName());
            }
            return false;
        }

        for (int i = 0; i < indices.length; i++) {
            final String index = indices[i];
            if (index == null || index.isEmpty()) {
                // not allowed
                if (isTraceEnabled && request != null) {
                    log.trace("At least one null or empty index for " + request.getClass().getName());
                }
                return false;
            }
        }

        return true;
    }

    /**
     * new
     * @param request
     * @param allowEmptyIndices
     * @return
     */
    @SuppressWarnings("rawtypes")
    private boolean getOrReplaceAllIndices(final Object request, final IndicesProvider provider, boolean allowEmptyIndices) {
        final boolean isDebugEnabled = log.isDebugEnabled();
        final boolean isTraceEnabled = log.isTraceEnabled();
        if (isTraceEnabled) {
            log.trace("getOrReplaceAllIndices() for " + request.getClass());
        }

        boolean result = true;

        if (request instanceof BulkRequest) {

            for (DocWriteRequest ar : ((BulkRequest) request).requests()) {
                result = getOrReplaceAllIndices(ar, provider, false) && result;
            }

        } else if (request instanceof MultiGetRequest) {

            for (ListIterator<Item> it = ((MultiGetRequest) request).getItems().listIterator(); it.hasNext();) {
                Item item = it.next();
                result = getOrReplaceAllIndices(item, provider, false) && result;
                /*if(item.index() == null || item.indices() == null || item.indices().length == 0) {
                    it.remove();
                }*/
            }

        } else if (request instanceof MultiSearchRequest) {

            for (ListIterator<SearchRequest> it = ((MultiSearchRequest) request).requests().listIterator(); it.hasNext();) {
                SearchRequest ar = it.next();
                result = getOrReplaceAllIndices(ar, provider, false) && result;
                /*if(ar.indices() == null || ar.indices().length == 0) {
                    it.remove();
                }*/
            }

        } else if (request instanceof MultiTermVectorsRequest) {

            for (ActionRequest ar : (Iterable<TermVectorsRequest>) () -> ((MultiTermVectorsRequest) request).iterator()) {
                result = getOrReplaceAllIndices(ar, provider, false) && result;
            }

        } else if (request instanceof PutMappingRequest) {
            PutMappingRequest pmr = (PutMappingRequest) request;
            Index concreteIndex = pmr.getConcreteIndex();
            if (concreteIndex != null && (pmr.indices() == null || pmr.indices().length == 0)) {
                String[] newIndices = provider.provide(new String[] { concreteIndex.getName() }, request, true);
                if (checkIndices(request, newIndices, true, allowEmptyIndices) == false) {
                    return false;
                }

                ((PutMappingRequest) request).indices(newIndices);
                ((PutMappingRequest) request).setConcreteIndex(null);
            } else {
                String[] newIndices = provider.provide(((PutMappingRequest) request).indices(), request, true);
                if (checkIndices(request, newIndices, false, allowEmptyIndices) == false) {
                    return false;
                }
                ((PutMappingRequest) request).indices(newIndices);
            }
        } else if (request instanceof RestoreSnapshotRequest) {

            if (!this.isLocalNodeElectedClusterManager.get()) {
                return true;
            }

            final RestoreSnapshotRequest restoreRequest = (RestoreSnapshotRequest) request;
            final SnapshotInfo snapshotInfo = SnapshotRestoreHelper.getSnapshotInfo(restoreRequest);

            if (snapshotInfo == null) {
                log.warn(
                    "snapshot repository '" + restoreRequest.repository() + "', snapshot '" + restoreRequest.snapshot() + "' not found"
                );
                provider.provide(new String[] { "*" }, request, false);
            } else {
                final List<String> requestedResolvedIndices = IndexUtils.filterIndices(
                    snapshotInfo.indices(),
                    restoreRequest.indices(),
                    restoreRequest.indicesOptions()
                );
                final List<String> renamedTargetIndices = renamedIndices(restoreRequest, requestedResolvedIndices);
                // final Set<String> indices = new HashSet<>(requestedResolvedIndices);
                // indices.addAll(renamedTargetIndices);
                if (isDebugEnabled) {
                    log.debug("snapshot: {} contains this indices: {}", snapshotInfo.snapshotId().getName(), renamedTargetIndices);
                }
                provider.provide(renamedTargetIndices.toArray(new String[0]), request, false);
            }

        } else if (request instanceof IndicesAliasesRequest) {
            for (AliasActions ar : ((IndicesAliasesRequest) request).getAliasActions()) {
                result = getOrReplaceAllIndices(ar, provider, false) && result;
            }
        } else if (request instanceof DeleteRequest) {
            String[] newIndices = provider.provide(((DeleteRequest) request).indices(), request, true);
            if (checkIndices(request, newIndices, true, allowEmptyIndices) == false) {
                return false;
            }
            ((DeleteRequest) request).index(newIndices.length != 1 ? null : newIndices[0]);
        } else if (request instanceof UpdateRequest) {
            String[] newIndices = provider.provide(((UpdateRequest) request).indices(), request, true);
            if (checkIndices(request, newIndices, true, allowEmptyIndices) == false) {
                return false;
            }
            ((UpdateRequest) request).index(newIndices.length != 1 ? null : newIndices[0]);
        } else if (request instanceof SingleShardRequest) {
            final SingleShardRequest<?> singleShardRequest = (SingleShardRequest<?>) request;
            final String index = singleShardRequest.index();
            String[] indices = provider.provide(index == null ? null : new String[] { index }, request, true);
            if (!checkIndices(request, indices, true, allowEmptyIndices)) {
                return false;
            }
            singleShardRequest.index(indices.length != 1 ? null : indices[0]);
        } else if (request instanceof FieldCapabilitiesIndexRequest) {
            // FieldCapabilitiesIndexRequest does not support replacing the indexes.
            // However, the indexes are always determined by FieldCapabilitiesRequest which will be reduced below
            // (implements Replaceable). So IF an index arrives here, we can be sure that we have
            // at least privileges for indices:data/read/field_caps
            FieldCapabilitiesIndexRequest fieldCapabilitiesRequest = (FieldCapabilitiesIndexRequest) request;

            String index = fieldCapabilitiesRequest.index();

            String[] newIndices = provider.provide(new String[] { index }, request, true);
            if (!checkIndices(request, newIndices, true, allowEmptyIndices)) {
                return false;
            }
        } else if (request instanceof IndexRequest) {
            String[] newIndices = provider.provide(((IndexRequest) request).indices(), request, true);
            if (checkIndices(request, newIndices, true, allowEmptyIndices) == false) {
                return false;
            }
            ((IndexRequest) request).index(newIndices.length != 1 ? null : newIndices[0]);
        } else if (request instanceof Replaceable) {
            String[] newIndices = provider.provide(((Replaceable) request).indices(), request, true);
            if (checkIndices(request, newIndices, false, allowEmptyIndices) == false) {
                return false;
            }
            ((Replaceable) request).indices(newIndices);
        } else if (request instanceof RolloverRequest rolloverRequest) {
            provider.provide(rolloverRequest.indices(), request, false);
            if (rolloverRequest.getNewIndexName() != null) { // only when target index is explicitly provided
                provider.provide(new String[] { rolloverRequest.getNewIndexName() }, request, false);
            }
        } else if (request instanceof BulkShardRequest) {
            provider.provide(((ReplicationRequest) request).indices(), request, false);
            // replace not supported?
        } else if (request instanceof ReplicationRequest) {
            String[] newIndices = provider.provide(((ReplicationRequest) request).indices(), request, true);
            if (checkIndices(request, newIndices, true, allowEmptyIndices) == false) {
                return false;
            }
            ((ReplicationRequest) request).index(newIndices.length != 1 ? null : newIndices[0]);
        } else if (request instanceof MultiGetRequest.Item) {
            String[] newIndices = provider.provide(((MultiGetRequest.Item) request).indices(), request, true);
            if (checkIndices(request, newIndices, true, allowEmptyIndices) == false) {
                return false;
            }
            ((MultiGetRequest.Item) request).index(newIndices.length != 1 ? null : newIndices[0]);
        } else if (request instanceof CreateIndexRequest) {
            String[] newIndices = provider.provide(((CreateIndexRequest) request).indices(), request, true);
            if (checkIndices(request, newIndices, true, allowEmptyIndices) == false) {
                return false;
            }
            ((CreateIndexRequest) request).index(newIndices.length != 1 ? null : newIndices[0]);
        } else if (request instanceof ResizeRequest) {
            // clone or shrink operations
            provider.provide(((ResizeRequest) request).indices(), request, true);
            provider.provide(((ResizeRequest) request).getTargetIndexRequest().indices(), request, true);
        } else if (request instanceof CreateDataStreamAction.Request) {
            provider.provide(((CreateDataStreamAction.Request) request).indices(), request, false);
        } else if (request instanceof ReindexRequest) {
            result = getOrReplaceAllIndices(((ReindexRequest) request).getDestination(), provider, false) && result;
            result = getOrReplaceAllIndices(((ReindexRequest) request).getSearchRequest(), provider, false) && result;
        } else if (request instanceof BaseNodesRequest) {
            // do nothing
        } else if (request instanceof MainRequest) {
            // do nothing
        } else if (request instanceof ClearScrollRequest) {
            // do nothing
        } else if (request instanceof SearchScrollRequest) {
            // do nothing
        } else if (request instanceof PutComponentTemplateAction.Request) {
            // do nothing
        } else {
            if (isDebugEnabled) {
                log.debug(request.getClass() + " not supported (It is likely not a indices related request)");
            }
            result = false;
        }

        return result;
    }

    private IndicesOptions indicesOptionsFrom(Object localRequest) {

        if (!respectRequestIndicesOptions) {
            return IndicesOptions.fromOptions(false, true, true, false, true);
        }

        if (IndicesRequest.class.isInstance(localRequest)) {
            return ((IndicesRequest) localRequest).indicesOptions();
        } else if (RestoreSnapshotRequest.class.isInstance(localRequest)) {
            return ((RestoreSnapshotRequest) localRequest).indicesOptions();
        } else {
            return IndicesOptions.fromOptions(false, true, true, false, true);
        }
    }

    public void updateConfig(PrivilegesEvaluator.GlobalDynamicSettings generalConfig) {
        respectRequestIndicesOptions = generalConfig.respectRequestIndicesOptions;
    }
}
