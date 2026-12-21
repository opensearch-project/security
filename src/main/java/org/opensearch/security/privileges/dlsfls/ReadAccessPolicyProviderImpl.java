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

package org.opensearch.security.privileges.dlsfls;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Supplier;

import com.google.common.base.Suppliers;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.index.security.IndexReadAccessPolicy;
import org.opensearch.index.security.ReadAccessPolicyProvider;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluationException;
import org.opensearch.security.resources.ResourceSharingReadRestrictions;

/**
 * Security plugin implementation of ReadAccessPolicyProvider.
 *
 * <p>ReadAccessPolicyProvider defines important API contracts which must be fulfilled by this class. Check the comments
 * in ReadAccessPolicyProvider.
 *
 * <p>The document-level policy of internal and plugin requests consists of the restrictions of resource sharing, see
 * {@link ResourceSharingReadRestrictions}. The policies of all other requests consist of the DLS, FLS and field masking
 * rules of the roles of the user.
 */
public final class ReadAccessPolicyProviderImpl implements ReadAccessPolicyProvider {

    private final DlsFlsBaseContext baseContext;
    private final ResourceSharingReadRestrictions resourceSharingReadRestrictions;

    public ReadAccessPolicyProviderImpl(DlsFlsBaseContext baseContext, ResourceSharingReadRestrictions resourceSharingReadRestrictions) {
        this.baseContext = baseContext;
        this.resourceSharingReadRestrictions = resourceSharingReadRestrictions;
    }

    @Override
    public IndexReadAccessPolicy.DocumentLevel getDocumentLevelReadAccessPolicy(List<String> concreteIndices) {
        Optional<IndexToRuleMap<DlsRestriction>> resourceSharingRestrictions = resourceSharingReadRestrictions.getRestrictions(
            concreteIndices
        );
        if (resourceSharingRestrictions.isPresent()) {
            return resourceSharingRestrictions.get().isUnrestricted()
                ? IndexReadAccessPolicy.DocumentLevel.unrestricted()
                : new DocumentLevelPolicy(resourceSharingRestrictions.get().getIndexMap());
        }

        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return IndexReadAccessPolicy.DocumentLevel.unrestricted();
        }

        try {
            IndexToRuleMap<DlsRestriction> restrictions = baseContext.config()
                .getDocumentPrivileges()
                .getRestrictions(privilegesContext, concreteIndices);
            return restrictions.isUnrestricted()
                ? IndexReadAccessPolicy.DocumentLevel.unrestricted()
                : new DocumentLevelPolicy(restrictions.getIndexMap());
        } catch (PrivilegesEvaluationException e) {
            throw new OpenSearchSecurityException("Unable to determine DLS policy", e);
        }
    }

    @Override
    public IndexReadAccessPolicy.DocumentLevel getDocumentLevelReadAccessPolicy(String concreteIndex) {
        return getDocumentLevelReadAccessPolicy(List.of(concreteIndex));
    }

    @Override
    public boolean hasAnyDocumentLevelAccessPolicyRestrictions() {
        if (resourceSharingReadRestrictions.hasAnyRestrictions()) {
            return true;
        }
        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return false;
        }
        return baseContext.config().getDocumentPrivileges().hasAnyRestrictedRules(privilegesContext);
    }

    @Override
    public IndexReadAccessPolicy.FieldLevel getFieldLevelReadAccessPolicy(List<String> concreteIndices) {
        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return IndexReadAccessPolicy.FieldLevel.unrestricted();
        }

        try {
            IndexToRuleMap<FieldPrivileges.FlsRule> restrictions = baseContext.config()
                .getFieldPrivileges()
                .getRestrictions(privilegesContext, concreteIndices);
            return restrictions.isUnrestricted()
                ? IndexReadAccessPolicy.FieldLevel.unrestricted()
                : new FieldLevelPolicy(restrictions.getIndexMap());
        } catch (PrivilegesEvaluationException e) {
            throw new OpenSearchSecurityException("Unable to determine FLS policy", e);
        }
    }

    @Override
    public IndexReadAccessPolicy.FieldLevel getFieldLevelReadAccessPolicy(String concreteIndex) {
        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return IndexReadAccessPolicy.FieldLevel.unrestricted();
        }

        try {
            FieldPrivileges.FlsRule rule = baseContext.config().getFieldPrivileges().getRestriction(privilegesContext, concreteIndex);
            return rule.hasRestrictions()
                ? new FieldLevelPolicy(ImmutableMap.of(concreteIndex, rule))
                : IndexReadAccessPolicy.FieldLevel.unrestricted();
        } catch (PrivilegesEvaluationException e) {
            throw new OpenSearchSecurityException("Unable to determine FLS policy", e);
        }
    }

    @Override
    public boolean hasAnyFieldLevelAccessPolicyRestrictions() {
        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return false;
        }
        return baseContext.config().getFieldPrivileges().hasAnyRestrictedRules(privilegesContext);
    }

    @Override
    public IndexReadAccessPolicy.FieldValueTransformations getFieldValueTransformationPolicy(List<String> concreteIndices) {
        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return IndexReadAccessPolicy.FieldValueTransformations.unrestricted();
        }

        try {
            IndexToRuleMap<FieldMasking.FieldMaskingRule> restrictions = baseContext.config()
                .getFieldMasking()
                .getRestrictions(privilegesContext, concreteIndices);
            return restrictions.isUnrestricted()
                ? IndexReadAccessPolicy.FieldValueTransformations.unrestricted()
                : new FieldValueTransformationPolicy(restrictions.getIndexMap());
        } catch (PrivilegesEvaluationException e) {
            throw new OpenSearchSecurityException("Unable to determine field masking policy", e);
        }
    }

    @Override
    public IndexReadAccessPolicy.FieldValueTransformations getFieldValueTransformationPolicy(String concreteIndex) {
        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return IndexReadAccessPolicy.FieldValueTransformations.unrestricted();
        }

        try {
            FieldMasking.FieldMaskingRule rule = baseContext.config().getFieldMasking().getRestriction(privilegesContext, concreteIndex);
            return rule.hasRestrictions()
                ? new FieldValueTransformationPolicy(ImmutableMap.of(concreteIndex, rule))
                : IndexReadAccessPolicy.FieldValueTransformations.unrestricted();
        } catch (PrivilegesEvaluationException e) {
            throw new OpenSearchSecurityException("Unable to determine field masking policy", e);
        }
    }

    @Override
    public boolean hasAnyFieldValueTransformationPolicyRestrictions() {
        PrivilegesEvaluationContext privilegesContext = baseContext.getPrivilegesEvaluationContext();
        if (privilegesContext == null) {
            return false;
        }
        return baseContext.config().getFieldMasking().hasAnyRestrictedRules(privilegesContext);
    }

    @Override
    public IndexReadAccessPolicy.Combined getReadAccessPolicy(String concreteIndex) {
        return IndexReadAccessPolicy.Combined.of(
            getDocumentLevelReadAccessPolicy(concreteIndex),
            getFieldLevelReadAccessPolicy(concreteIndex),
            getFieldValueTransformationPolicy(concreteIndex)
        );
    }

    /**
     * Security's immutable implementation of a grouped document-level read-access policy. Rules for an index that the policy does
     * not cover are rejected, so that a caller cannot accidentally read an index without its restrictions.
     */
    static final class DocumentLevelPolicy implements IndexReadAccessPolicy.DocumentLevel {

        private final ImmutableMap<String, ? extends Rule> rulesByIndex;
        private final boolean hasRestrictions;
        private final Supplier<ImmutableList<IndexGroup>> indexGroups;

        /**
         * @param rulesByIndex the document-level rule of each covered concrete index; indices with an equal rule share an index
         *                     group
         */
        DocumentLevelPolicy(ImmutableMap<String, ? extends Rule> rulesByIndex) {
            this.rulesByIndex = rulesByIndex;
            this.hasRestrictions = rulesByIndex.values().stream().anyMatch(Rule::hasRestrictions);
            this.indexGroups = Suppliers.memoize(() -> groupByRule(rulesByIndex, IndexGroupImpl::new));
        }

        @Override
        public boolean hasRestrictions() {
            return hasRestrictions;
        }

        @Override
        public Set<String> coveredConcreteIndices() {
            return rulesByIndex.keySet();
        }

        @Override
        public Rule ruleForIndex(String concreteIndex) {
            Rule rule = rulesByIndex.get(concreteIndex);
            if (rule == null) {
                throw new IllegalArgumentException("Concrete index [" + concreteIndex + "] is not covered by this document-level policy");
            }
            return rule;
        }

        @Override
        public Collection<IndexGroup> indexGroups() {
            return indexGroups.get();
        }

        private record IndexGroupImpl(Set<String> concreteIndices, Rule rule) implements IndexGroup {
        }
    }

    /**
     * Security's immutable field-level read-access policy for a set of concrete indices.
     *
     * <ul>
     *   <li>It captures the effective FLS rules of the request when it is created, so it does not depend on the calling
     *       thread's context.</li>
     *   <li>Indices with an equal rule share an index group.</li>
     *   <li>Field names are evaluated with the same rule semantics as the Lucene FLS implementation, including rules on
     *       parent objects.</li>
     *   <li>Restrictions for an index that the policy does not cover are rejected, so that a caller cannot accidentally
     *       read an index without its restrictions.</li>
     * </ul>
     */
    static final class FieldLevelPolicy implements IndexReadAccessPolicy.FieldLevel {

        private final ImmutableMap<String, ? extends Rule> rulesByIndex;
        private final boolean hasRestrictions;
        private final Supplier<ImmutableList<IndexGroup>> indexGroups;

        /**
         * @param rulesByIndex the field-level rule of each covered concrete index; indices with an equal rule share an index group
         */
        FieldLevelPolicy(ImmutableMap<String, ? extends Rule> rulesByIndex) {
            this.rulesByIndex = rulesByIndex;
            this.hasRestrictions = rulesByIndex.values().stream().anyMatch(Rule::hasRestrictions);
            this.indexGroups = Suppliers.memoize(() -> groupByRule(rulesByIndex, IndexGroupImpl::new));
        }

        @Override
        public boolean hasRestrictions() {
            return hasRestrictions;
        }

        @Override
        public Set<String> coveredConcreteIndices() {
            return rulesByIndex.keySet();
        }

        @Override
        public Rule ruleForIndex(String concreteIndex) {
            Rule rule = rulesByIndex.get(concreteIndex);
            if (rule == null) {
                throw new IllegalArgumentException("Concrete index [" + concreteIndex + "] is not covered by this field-level policy");
            }
            return rule;
        }

        @Override
        public Collection<IndexGroup> indexGroups() {
            return indexGroups.get();
        }

        @Override
        public String toString() {
            return "FieldLevelPolicy{rulesByIndex=" + rulesByIndex + "}";
        }

        private record IndexGroupImpl(Set<String> concreteIndices, Rule rule) implements IndexGroup {
        }
    }

    /**
     * Security's immutable field-value transformation policy, which defines field masking, for a set of concrete indices.
     *
     * <ul>
     *   <li>It captures the effective field masking rules of the request when it is created, so it does not depend on the
     *       calling thread's context.</li>
     *   <li>Indices with an equal rule share an index group.</li>
     *   <li>Rules for an index that the policy does not cover are rejected, so that a caller cannot accidentally read an
     *       index without its transformations.</li>
     * </ul>
     */
    static final class FieldValueTransformationPolicy implements IndexReadAccessPolicy.FieldValueTransformations {

        private final ImmutableMap<String, ? extends Rule> rulesByIndex;
        private final boolean hasRestrictions;
        private final Supplier<ImmutableList<IndexGroup>> indexGroups;

        /**
         * @param rulesByIndex the field-value transformation rule of each covered concrete index; indices with an equal rule share an index group
         */
        FieldValueTransformationPolicy(ImmutableMap<String, ? extends Rule> rulesByIndex) {
            this.rulesByIndex = rulesByIndex;
            this.hasRestrictions = rulesByIndex.values().stream().anyMatch(Rule::hasRestrictions);
            this.indexGroups = Suppliers.memoize(() -> groupByRule(rulesByIndex, IndexGroupImpl::new));
        }

        @Override
        public boolean hasRestrictions() {
            return hasRestrictions;
        }

        @Override
        public Set<String> coveredConcreteIndices() {
            return rulesByIndex.keySet();
        }

        @Override
        public Rule ruleForIndex(String concreteIndex) {
            Rule rule = rulesByIndex.get(concreteIndex);
            if (rule == null) {
                throw new IllegalArgumentException("Concrete index [" + concreteIndex + "] is not covered by this field masking policy");
            }
            return rule;
        }

        @Override
        public Collection<IndexGroup> indexGroups() {
            return indexGroups.get();
        }

        @Override
        public String toString() {
            return "FieldValueTransformationPolicy{rulesByIndex=" + rulesByIndex + "}";
        }

        private record IndexGroupImpl(Set<String> concreteIndices, Rule rule) implements IndexGroup {
        }
    }

    /**
     * Returns one group per distinct rule, containing all indices with an equal rule. Groups and their indices keep the
     * order of {@code rulesByIndex}.
     */
    static <R, G> ImmutableList<G> groupByRule(ImmutableMap<String, R> rulesByIndex, BiFunction<ImmutableSet<String>, R, G> groupFactory) {
        Map<R, ImmutableSet.Builder<String>> indicesByRule = new LinkedHashMap<>();
        rulesByIndex.forEach((index, rule) -> indicesByRule.computeIfAbsent(rule, ignored -> ImmutableSet.builder()).add(index));

        ImmutableList.Builder<G> groups = ImmutableList.builderWithExpectedSize(indicesByRule.size());
        indicesByRule.forEach((rule, indices) -> groups.add(groupFactory.apply(indices.build(), rule)));
        return groups.build();
    }

}
