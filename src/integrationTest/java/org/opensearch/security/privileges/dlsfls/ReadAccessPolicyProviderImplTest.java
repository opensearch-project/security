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

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.google.common.collect.ImmutableMap;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Suite;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.common.settings.Settings;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.MatchNoneQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.security.FieldValueTransformation;
import org.opensearch.index.security.IndexReadAccessPolicy;
import org.opensearch.security.privileges.CompiledRoles;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.resources.ResourceSharingReadRestrictions;
import org.opensearch.security.securityconf.FlattenedActionGroups;
import org.opensearch.security.util.MockPrivilegeEvaluationContextBuilder;
import org.opensearch.test.framework.TestSecurityConfig;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.sameInstance;
import static org.opensearch.security.util.MockIndexMetadataBuilder.indices;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests on ReadAccessPolicyProviderImpl. The privileges are evaluated by real DocumentPrivileges, FieldPrivileges and
 * FieldMasking instances created from role configurations; only the access to the current request is mocked.
 */
@RunWith(Suite.class)
@Suite.SuiteClasses({
    ReadAccessPolicyProviderImplTest.DocumentLevel.class,
    ReadAccessPolicyProviderImplTest.FieldLevel.class,
    ReadAccessPolicyProviderImplTest.FieldValueTransformations.class,
    ReadAccessPolicyProviderImplTest.ResourceSharing.class,
    ReadAccessPolicyProviderImplTest.DocumentLevelPolicy.class })
public class ReadAccessPolicyProviderImplTest {

    static final Metadata INDEX_METADATA = indices("logs-a", "logs-b", "logs-c", "logs-d", "public").build();

    public static class DocumentLevel {
        @Test
        public void unrestrictedWithoutUserContext() {
            ReadAccessPolicyProviderImpl provider = provider(mock(DlsFlsBaseContext.class));

            assertThat(
                provider.getDocumentLevelReadAccessPolicy(List.of("logs-a")),
                sameInstance(IndexReadAccessPolicy.DocumentLevel.unrestricted())
            );
            assertThat(
                provider.getDocumentLevelReadAccessPolicy("logs-a"),
                sameInstance(IndexReadAccessPolicy.DocumentLevel.unrestricted())
            );
            assertFalse(provider.hasAnyDocumentLevelAccessPolicyRestrictions());
        }

        @Test
        public void unrestrictedWithoutDlsRule() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("non_dls_role"),
                new TestSecurityConfig.Role("non_dls_role").indexPermissions("*").on("*")
            );

            assertThat(
                provider.getDocumentLevelReadAccessPolicy(List.of("logs-a", "logs-b")),
                sameInstance(IndexReadAccessPolicy.DocumentLevel.unrestricted())
            );
            assertFalse(provider.hasAnyDocumentLevelAccessPolicyRestrictions());
        }

        @Test
        public void matchNoneForIndexWithoutPrivileges() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("dls_role"),
                new TestSecurityConfig.Role("dls_role").indexPermissions("*").dls(QueryBuilders.termQuery("tenant", "blue")).on("logs-*")
            );

            QueryBuilder query = provider.getDocumentLevelReadAccessPolicy(List.of("logs-a", "public")).ruleForIndex("public").query();

            assertThat(query, instanceOf(MatchNoneQueryBuilder.class));
        }

        @Test
        public void combinesQueriesOfSeveralRolesWithShould() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("dls_role_1", "dls_role_2"),
                new TestSecurityConfig.Role("dls_role_1").indexPermissions("*").dls(QueryBuilders.termQuery("tenant", "blue")).on("logs-*"),
                new TestSecurityConfig.Role("dls_role_2").indexPermissions("*").dls(QueryBuilders.termQuery("tenant", "green")).on("logs-a")
            );

            QueryBuilder query = provider.getDocumentLevelReadAccessPolicy(List.of("logs-a")).ruleForIndex("logs-a").query();

            assertThat(query, instanceOf(BoolQueryBuilder.class));
            BoolQueryBuilder bool = (BoolQueryBuilder) query;
            assertThat(bool.should(), hasSize(2));
            assertThat(bool.minimumShouldMatch(), is("1"));
            assertTrue(provider.hasAnyDocumentLevelAccessPolicyRestrictions());
        }

        @Test
        public void groupsIndicesWithEqualRestrictions() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("dls_role", "non_dls_role"),
                new TestSecurityConfig.Role("dls_role").indexPermissions("*").dls(QueryBuilders.termQuery("tenant", "blue")).on("logs-*"),
                new TestSecurityConfig.Role("non_dls_role").indexPermissions("*").on("public")
            );

            IndexReadAccessPolicy.DocumentLevel policy = provider.getDocumentLevelReadAccessPolicy(List.of("logs-a", "logs-b", "public"));

            assertTrue(policy.hasRestrictions());
            assertThat(
                policy.indexGroups().stream().map(IndexReadAccessPolicy.DocumentLevel.IndexGroup::concreteIndices).toList(),
                is(List.of(Set.of("logs-a", "logs-b"), Set.of("public")))
            );
            assertFalse(policy.ruleForIndex("public").hasRestrictions());
            assertThrows(IllegalArgumentException.class, () -> policy.ruleForIndex("other"));
        }

        @Test
        public void failsClosedOnEvaluationError() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                MockPrivilegeEvaluationContextBuilder.ctx().roles("dls_role").attr("attr.attr_a", "a").indexMetadata(INDEX_METADATA).get(),
                new TestSecurityConfig.Role("dls_role").indexPermissions("*")
                    .dls(QueryBuilders.termQuery("tenant", "blue"))
                    .on("/logs-${attr.attr_a}\\/")
            );

            OpenSearchSecurityException exception = assertThrows(
                OpenSearchSecurityException.class,
                () -> provider.getDocumentLevelReadAccessPolicy(List.of("logs-a"))
            );
            assertThat(exception.getMessage(), containsString("Unable to determine DLS policy"));
        }
    }

    public static class FieldLevel {
        @Test
        public void unrestrictedWithoutUserContext() {
            ReadAccessPolicyProviderImpl provider = provider(mock(DlsFlsBaseContext.class));

            assertThat(provider.getFieldLevelReadAccessPolicy("logs-a"), sameInstance(IndexReadAccessPolicy.FieldLevel.unrestricted()));
            assertFalse(provider.hasAnyFieldLevelAccessPolicyRestrictions());
        }

        @Test
        public void unrestrictedWithoutFlsRule() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("non_fls_role"),
                new TestSecurityConfig.Role("non_fls_role").indexPermissions("*").on("*")
            );

            assertThat(
                provider.getFieldLevelReadAccessPolicy(List.of("logs-a", "logs-b")),
                sameInstance(IndexReadAccessPolicy.FieldLevel.unrestricted())
            );
            assertThat(provider.getFieldLevelReadAccessPolicy("logs-a"), sameInstance(IndexReadAccessPolicy.FieldLevel.unrestricted()));
            assertFalse(provider.hasAnyFieldLevelAccessPolicyRestrictions());
        }

        @Test
        public void appliesExcludeRuleIncludingObjectMembers() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("fls_role"),
                new TestSecurityConfig.Role("fls_role").indexPermissions("*").fls("~secret", "~details.secret").on("logs-*")
            );

            IndexReadAccessPolicy.FieldLevel policy = provider.getFieldLevelReadAccessPolicy(List.of("logs-a"));
            IndexReadAccessPolicy.FieldLevel.Rule rule = policy.ruleForIndex("logs-a");

            assertTrue(policy.hasRestrictions());
            assertTrue(rule.isFieldAllowed("visible"));
            assertTrue(rule.isFieldAllowed("details.visible"));
            assertFalse(rule.isFieldAllowed("secret"));
            assertFalse(rule.isFieldAllowed("secret.keyword"));
            assertFalse(rule.isFieldAllowed("details.secret"));
            assertTrue(provider.hasAnyFieldLevelAccessPolicyRestrictions());
        }

        @Test
        public void appliesIncludeRuleToObjectMembers() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("fls_role"),
                new TestSecurityConfig.Role("fls_role").indexPermissions("*").fls("category", "details").on("logs-*")
            );

            IndexReadAccessPolicy.FieldLevel.Rule rule = provider.getFieldLevelReadAccessPolicy("logs-a").ruleForIndex("logs-a");

            assertTrue(rule.isFieldAllowed("category"));
            assertTrue(rule.isFieldAllowed("details.secret"));
            assertFalse(rule.isFieldAllowed("tenant"));
        }

        @Test
        public void groupsIndicesWithTheSameRule() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("hide_secret", "hide_tenant", "non_fls_role"),
                new TestSecurityConfig.Role("hide_secret").indexPermissions("*").fls("~secret").on("logs-a", "logs-c"),
                new TestSecurityConfig.Role("hide_tenant").indexPermissions("*").fls("~tenant").on("logs-b"),
                new TestSecurityConfig.Role("non_fls_role").indexPermissions("*").on("logs-d")
            );

            IndexReadAccessPolicy.FieldLevel policy = provider.getFieldLevelReadAccessPolicy(
                List.of("logs-a", "logs-b", "logs-c", "logs-d")
            );

            assertTrue(policy.hasRestrictions());
            assertThat(policy.coveredConcreteIndices(), is(Set.of("logs-a", "logs-b", "logs-c", "logs-d")));
            assertThat(
                policy.indexGroups().stream().map(IndexReadAccessPolicy.FieldLevel.IndexGroup::concreteIndices).toList(),
                is(List.of(Set.of("logs-a", "logs-c"), Set.of("logs-b"), Set.of("logs-d")))
            );
            assertFalse(policy.ruleForIndex("logs-c").isFieldAllowed("secret"));
            assertTrue(policy.ruleForIndex("logs-c").isFieldAllowed("tenant"));
            assertFalse(policy.ruleForIndex("logs-b").isFieldAllowed("tenant"));
            assertFalse(policy.ruleForIndex("logs-d").hasRestrictions());
            assertThrows(IllegalArgumentException.class, () -> policy.ruleForIndex("other"));
        }

        @Test
        public void groupsIndicesWithEqualRulesOfSeveralRoles() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("hide_secret", "hide_tenant", "hide_other"),
                new TestSecurityConfig.Role("hide_secret").indexPermissions("*").fls("~secret").on("logs-*"),
                new TestSecurityConfig.Role("hide_tenant").indexPermissions("*").fls("~tenant").on("logs-*"),
                new TestSecurityConfig.Role("hide_other").indexPermissions("*").fls("~other").on("logs-c")
            );

            IndexReadAccessPolicy.FieldLevel policy = provider.getFieldLevelReadAccessPolicy(List.of("logs-a", "logs-b", "logs-c"));

            assertThat(
                policy.indexGroups().stream().map(IndexReadAccessPolicy.FieldLevel.IndexGroup::concreteIndices).toList(),
                is(List.of(Set.of("logs-a", "logs-b"), Set.of("logs-c")))
            );
            assertFalse(policy.ruleForIndex("logs-a").isFieldAllowed("secret"));
            assertFalse(policy.ruleForIndex("logs-a").isFieldAllowed("tenant"));
            assertTrue(policy.ruleForIndex("logs-a").isFieldAllowed("other"));
            assertFalse(policy.ruleForIndex("logs-c").isFieldAllowed("other"));
        }

        @Test
        public void doesNotDependOnLaterThreadContext() throws Exception {
            DlsFlsBaseContext baseContext = baseContext(
                ctx("fls_role"),
                new TestSecurityConfig.Role("fls_role").indexPermissions("*").fls("~secret").on("logs-*")
            );
            IndexReadAccessPolicy.FieldLevel policy = provider(baseContext).getFieldLevelReadAccessPolicy(List.of("logs-a"));

            when(baseContext.getPrivilegesEvaluationContext()).thenReturn(null);

            assertFalse(policy.ruleForIndex("logs-a").isFieldAllowed("secret"));
        }

        @Test
        public void failsClosedOnEvaluationError() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                MockPrivilegeEvaluationContextBuilder.ctx().roles("fls_role").attr("attr.attr_a", "a").indexMetadata(INDEX_METADATA).get(),
                new TestSecurityConfig.Role("fls_role").indexPermissions("*").fls("~secret").on("/logs-${attr.attr_a}\\/")
            );

            assertThrows(OpenSearchSecurityException.class, () -> provider.getFieldLevelReadAccessPolicy(List.of("logs-a")));
            assertThrows(OpenSearchSecurityException.class, () -> provider.getFieldLevelReadAccessPolicy("logs-a"));
        }
    }

    public static class FieldValueTransformations {
        @Test
        public void unrestrictedWithoutUserContext() {
            ReadAccessPolicyProviderImpl provider = provider(mock(DlsFlsBaseContext.class));

            IndexReadAccessPolicy.FieldValueTransformations policy = provider.getFieldValueTransformationPolicy(List.of("logs-a"));

            assertThat(policy, sameInstance(IndexReadAccessPolicy.FieldValueTransformations.unrestricted()));
            assertThat(provider.getFieldValueTransformationPolicy("logs-a"), sameInstance(policy));
            assertThat(
                policy.ruleForIndex("logs-a").resolve(Set.of("visible", "secret")),
                is(Map.of("visible", FieldValueTransformation.none(), "secret", FieldValueTransformation.none()))
            );
            assertFalse(provider.hasAnyFieldValueTransformationPolicyRestrictions());
        }

        @Test
        public void unrestrictedWithoutMaskingRule() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("non_fm_role"),
                new TestSecurityConfig.Role("non_fm_role").indexPermissions("*").on("*")
            );

            assertThat(
                provider.getFieldValueTransformationPolicy(List.of("logs-a")),
                sameInstance(IndexReadAccessPolicy.FieldValueTransformations.unrestricted())
            );
            assertFalse(provider.hasAnyFieldValueTransformationPolicyRestrictions());
        }

        @Test
        public void resolvesEffectiveMaskingRule() throws Exception {
            DlsFlsBaseContext baseContext = baseContext(
                ctx("fm_role", "non_fm_role"),
                new TestSecurityConfig.Role("fm_role").indexPermissions("*").maskedFields("secret::SHA-256").on("logs-*"),
                new TestSecurityConfig.Role("non_fm_role").indexPermissions("*").on("public")
            );
            ReadAccessPolicyProviderImpl provider = provider(baseContext);

            IndexReadAccessPolicy.FieldValueTransformations policy = provider.getFieldValueTransformationPolicy(
                List.of("logs-a", "logs-b", "public")
            );
            when(baseContext.getPrivilegesEvaluationContext()).thenReturn(null);
            IndexReadAccessPolicy.FieldValueTransformations.Rule rule = policy.ruleForIndex("logs-a");

            assertTrue(policy.hasRestrictions());
            assertThat(rule.resolve("secret"), instanceOf(FieldValueTransformation.Hash.class));
            assertThat(
                ((FieldValueTransformation.Hash) rule.resolve("secret")).algorithm(),
                is(FieldValueTransformation.HashAlgorithm.SHA_256)
            );
            assertThat(rule.resolve("visible"), is(FieldValueTransformation.none()));
            Map<String, FieldValueTransformation> bulk = rule.resolve(Set.of("visible", "secret"));
            assertThat(bulk.get("visible"), is(FieldValueTransformation.none()));
            assertThat(bulk.get("secret"), instanceOf(FieldValueTransformation.Hash.class));
            assertFalse(policy.ruleForIndex("public").hasRestrictions());
            assertThrows(IllegalArgumentException.class, () -> policy.ruleForIndex("other"));
        }

        @Test
        public void groupsIndicesWithEqualRules() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("mask_secret", "mask_tenant", "mask_other"),
                new TestSecurityConfig.Role("mask_secret").indexPermissions("*").maskedFields("secret::SHA-256").on("logs-*"),
                new TestSecurityConfig.Role("mask_tenant").indexPermissions("*").maskedFields("tenant").on("logs-*"),
                new TestSecurityConfig.Role("mask_other").indexPermissions("*").maskedFields("other::SHA-512").on("logs-c")
            );

            IndexReadAccessPolicy.FieldValueTransformations policy = provider.getFieldValueTransformationPolicy(
                List.of("logs-a", "logs-b", "logs-c", "logs-d")
            );

            assertThat(
                policy.indexGroups().stream().map(IndexReadAccessPolicy.FieldValueTransformations.IndexGroup::concreteIndices).toList(),
                is(List.of(Set.of("logs-a", "logs-b", "logs-d"), Set.of("logs-c")))
            );
            assertThat(
                ((FieldValueTransformation.Hash) policy.ruleForIndex("logs-a").resolve("secret")).algorithm(),
                is(FieldValueTransformation.HashAlgorithm.SHA_256)
            );
            assertThat(policy.ruleForIndex("logs-a").resolve("other"), is(FieldValueTransformation.none()));
            assertThat(
                ((FieldValueTransformation.Hash) policy.ruleForIndex("logs-c").resolve("other")).algorithm(),
                is(FieldValueTransformation.HashAlgorithm.SHA_512)
            );
        }

        @Test
        public void singleIndexPolicy() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                ctx("fm_role"),
                new TestSecurityConfig.Role("fm_role").indexPermissions("*").maskedFields("secret::SHA-256").on("logs-*")
            );

            IndexReadAccessPolicy.FieldValueTransformations policy = provider.getFieldValueTransformationPolicy("logs-a");

            assertThat(policy.coveredConcreteIndices(), is(Set.of("logs-a")));
            assertThat(policy.ruleForIndex("logs-a").resolve("secret"), instanceOf(FieldValueTransformation.Hash.class));
            assertTrue(provider.hasAnyFieldValueTransformationPolicyRestrictions());
        }

        @Test
        public void failsClosedOnEvaluationError() throws Exception {
            ReadAccessPolicyProviderImpl provider = provider(
                MockPrivilegeEvaluationContextBuilder.ctx().roles("fm_role").attr("attr.attr_a", "a").indexMetadata(INDEX_METADATA).get(),
                new TestSecurityConfig.Role("fm_role").indexPermissions("*").maskedFields("secret").on("/logs-${attr.attr_a}\\/")
            );

            OpenSearchSecurityException exception = assertThrows(
                OpenSearchSecurityException.class,
                () -> provider.getFieldValueTransformationPolicy(List.of("logs-a"))
            );
            assertThat(exception.getMessage(), containsString("Unable to determine field masking policy"));
        }
    }

    /**
     * Tests on internal and plugin requests, which are restricted by resource sharing.
     */
    public static class ResourceSharing {
        @Test
        public void usesRestrictionsOfResourceSharing() {
            QueryBuilder sharedResources = QueryBuilders.termsQuery("all_shared_principals", "user:alice");
            ResourceSharingReadRestrictions resourceSharingReadRestrictions = mock(ResourceSharingReadRestrictions.class);
            when(resourceSharingReadRestrictions.getRestrictions(List.of("resources", "logs-a"))).thenReturn(
                Optional.of(
                    new IndexToRuleMap<>(
                        ImmutableMap.of(
                            "resources",
                            new DlsRestriction(
                                List.of(new DocumentPrivileges.RenderedDlsQuery(sharedResources, sharedResources.toString()))
                            ),
                            "logs-a",
                            DlsRestriction.NONE
                        )
                    )
                )
            );
            when(resourceSharingReadRestrictions.hasAnyRestrictions()).thenReturn(true);
            ReadAccessPolicyProviderImpl provider = new ReadAccessPolicyProviderImpl(
                mock(DlsFlsBaseContext.class),
                resourceSharingReadRestrictions
            );

            IndexReadAccessPolicy.DocumentLevel policy = provider.getDocumentLevelReadAccessPolicy(List.of("resources", "logs-a"));

            assertTrue(policy.hasRestrictions());
            assertThat(policy.ruleForIndex("resources").query(), sameInstance(sharedResources));
            assertFalse(policy.ruleForIndex("logs-a").hasRestrictions());
            assertTrue(provider.hasAnyDocumentLevelAccessPolicyRestrictions());
        }

        @Test
        public void unrestrictedIfResourceSharingRestrictsNoIndex() {
            ResourceSharingReadRestrictions resourceSharingReadRestrictions = mock(ResourceSharingReadRestrictions.class);
            when(resourceSharingReadRestrictions.getRestrictions(List.of("logs-a"))).thenReturn(
                Optional.of(new IndexToRuleMap<>(ImmutableMap.of("logs-a", DlsRestriction.NONE)))
            );
            ReadAccessPolicyProviderImpl provider = new ReadAccessPolicyProviderImpl(
                mock(DlsFlsBaseContext.class),
                resourceSharingReadRestrictions
            );

            assertThat(
                provider.getDocumentLevelReadAccessPolicy(List.of("logs-a")),
                sameInstance(IndexReadAccessPolicy.DocumentLevel.unrestricted())
            );
        }
    }

    /**
     * Unit tests on the inner class ReadAccessPolicyProviderImpl.DocumentLevelPolicy
     */
    public static class DocumentLevelPolicy {
        @Test
        public void groupsIndicesWithSharedRestrictions() {
            QueryBuilder restriction = QueryBuilders.termQuery("tenant", "blue");
            IndexReadAccessPolicy.DocumentLevel policy = new ReadAccessPolicyProviderImpl.DocumentLevelPolicy(
                ImmutableMap.of(
                    "logs-2025",
                    IndexReadAccessPolicy.DocumentLevel.Rule.of(restriction),
                    "logs-2026",
                    IndexReadAccessPolicy.DocumentLevel.Rule.of(restriction),
                    "public-logs",
                    IndexReadAccessPolicy.DocumentLevel.Rule.unrestricted()
                )
            );

            assertThat(policy.hasRestrictions(), is(true));
            assertThat(policy.coveredConcreteIndices(), is(Set.of("logs-2025", "logs-2026", "public-logs")));
            assertThat(policy.ruleForIndex("logs-2025").query(), sameInstance(restriction));
            assertThat(policy.ruleForIndex("public-logs").hasRestrictions(), is(false));
            assertThat(policy.indexGroups(), hasSize(2));
        }

        @Test
        public void rejectsIndexItDoesNotCover() {
            IndexReadAccessPolicy.DocumentLevel policy = new ReadAccessPolicyProviderImpl.DocumentLevelPolicy(
                ImmutableMap.of("logs", IndexReadAccessPolicy.DocumentLevel.Rule.of(QueryBuilders.termQuery("tenant", "blue")))
            );

            assertThrows(IllegalArgumentException.class, () -> policy.ruleForIndex("other"));
        }
    }

    static ReadAccessPolicyProviderImpl provider(PrivilegesEvaluationContext context, TestSecurityConfig.Role... roles) {
        return provider(baseContext(context, roles));
    }

    static ReadAccessPolicyProviderImpl provider(DlsFlsBaseContext baseContext) {
        return new ReadAccessPolicyProviderImpl(baseContext, mock(ResourceSharingReadRestrictions.class));
    }

    static DlsFlsBaseContext baseContext(PrivilegesEvaluationContext context, TestSecurityConfig.Role... roles) {
        DlsFlsProcessedConfig config = new DlsFlsProcessedConfig(
            new CompiledRoles(
                TestSecurityConfig.Role.toRolesConfiguration(roles),
                FlattenedActionGroups.EMPTY,
                DocumentPrivilegesTest.xContentRegistry,
                FieldMasking.Config.DEFAULT,
                false
            ),
            INDEX_METADATA.getIndicesLookup(),
            DocumentPrivilegesTest.xContentRegistry,
            Settings.builder().put("plugins.security.dfm_empty_overrides_all", true).build(),
            FieldMasking.Config.DEFAULT
        );
        DlsFlsBaseContext baseContext = mock(DlsFlsBaseContext.class);
        when(baseContext.getPrivilegesEvaluationContext()).thenReturn(context);
        when(baseContext.config()).thenReturn(config);
        return baseContext;
    }

    static PrivilegesEvaluationContext ctx(String... roles) {
        return MockPrivilegeEvaluationContextBuilder.ctx().roles(roles).indexMetadata(INDEX_METADATA).get();
    }
}
