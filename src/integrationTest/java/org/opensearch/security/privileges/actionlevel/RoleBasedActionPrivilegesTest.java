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
package org.opensearch.security.privileges.actionlevel;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.SortedMap;
import java.util.stream.Collectors;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Suite;

import org.opensearch.action.OriginalIndices;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.IndexAbstraction;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.metadata.ResolvedIndices;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.common.unit.ByteSizeUnit;
import org.opensearch.core.common.unit.ByteSizeValue;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.privileges.CompiledRoles;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluatorResponse;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.securityconf.FlattenedActionGroups;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.RoleV7;
import org.opensearch.security.user.User;
import org.opensearch.security.util.MockIndexMetadataBuilder;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.opensearch.security.privileges.PrivilegeEvaluatorResponseMatcher.isAllowed;
import static org.opensearch.security.privileges.PrivilegeEvaluatorResponseMatcher.isForbidden;
import static org.opensearch.security.privileges.PrivilegeEvaluatorResponseMatcher.isPartiallyOk;
import static org.opensearch.security.privileges.PrivilegeEvaluatorResponseMatcher.missingPrivileges;
import static org.opensearch.security.util.MockIndexMetadataBuilder.dataStreams;
import static org.opensearch.security.util.MockIndexMetadataBuilder.indices;
import static org.opensearch.security.util.MockPrivilegeEvaluationContextBuilder.ctx;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests for ActionPrivileges. As the ActionPrivileges provides quite a few different code paths for checking
 * privileges with different performance characteristics, this test suite defines different test cases for making sure
 * all these code paths are tested. So, all functionality must be tested for "well-known" actions and non-well-known
 * actions. For index privileges, there are a couple of more tests dimensions. See below.
 */
@RunWith(Suite.class)
@Suite.SuiteClasses({
    RoleBasedActionPrivilegesTest.ClusterPrivileges.class,
    RoleBasedActionPrivilegesTest.IndexPrivileges.IndicesAndAliases.class,
    RoleBasedActionPrivilegesTest.IndexPrivileges.DataStreams.class,
    RoleBasedActionPrivilegesTest.Misc.class,
    RoleBasedActionPrivilegesTest.StatefulIndexPrivilegesHeapSize.class })
public class RoleBasedActionPrivilegesTest {

    static RoleBasedActionPrivileges createSubject(
        SecurityDynamicConfiguration<RoleV7> roles,
        FlattenedActionGroups actionGroups,
        Settings settings
    ) {
        return new RoleBasedActionPrivileges(
            new CompiledRoles(roles, actionGroups, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),
            RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
            settings,
            false
        );
    }

    public static class ClusterPrivileges {
        @Test
        public void asyncSearchSeparatesOperationsMonitoringAndIndexAccess() throws Exception {
            var groups = DefaultObjectMapper.yamlMapper().readTree(Path.of("../../../config/action_groups.yml").toFile());
            var actionGroups = new FlattenedActionGroups(SecurityDynamicConfiguration.fromNode(groups, CType.ACTIONGROUPS, 2, 0, 0));
            var roles = SecurityDynamicConfiguration.fromYaml("""
                analyst:
                  cluster_permissions: [async_search]
                observer:
                  cluster_permissions: [async_search_monitor]
                """, CType.ROLES);
            var subject = createSubject(roles, actionGroups, Settings.EMPTY);
            var analyst = ctx().roles("analyst").indexMetadata(indices("logs").build()).get();
            var observer = ctx().roles("observer").get();
            String prefix = "cluster:admin/opendistro/asynchronous_search/";

            for (String operation : List.of("submit", "get", "delete")) {
                assertThat(subject.hasClusterPrivilege(analyst, prefix + operation), isAllowed());
                assertThat(subject.hasClusterPrivilege(observer, prefix + operation), isForbidden());
            }
            assertThat(subject.hasClusterPrivilege(analyst, prefix + "stats"), isForbidden());
            assertThat(subject.hasClusterPrivilege(observer, prefix + "stats"), isAllowed());
            assertThat(
                subject.hasIndexPrivilege(analyst, ImmutableSet.of("indices:data/read/search"), ResolvedIndices.of("logs")),
                isForbidden()
            );
        }

        @Test
        public void knnFullAccessCanPageThroughTheTrainingIndex() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromNode(
                DefaultObjectMapper.yamlMapper().readTree(Path.of("../../../config/roles.yml").toFile()),
                CType.ROLES,
                2,
                0,
                0
            );
            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);
            PrivilegesEvaluationContext fullAccess = ctx().roles("knn_full_access").get();
            PrivilegesEvaluationContext readAccess = ctx().roles("knn_read_access").get();

            for (String action : List.of(
                "cluster:admin/knn_training_job_router_action",
                "indices:data/read/scroll",
                "indices:data/read/scroll/clear"
            )) {
                assertThat(subject.hasClusterPrivilege(fullAccess, action), isAllowed());
                assertThat(subject.hasClusterPrivilege(readAccess, action), isForbidden());
            }
            // The scroll grants do not widen the role to other cluster level read actions.
            assertThat(subject.hasClusterPrivilege(fullAccess, "indices:data/read/mget"), isForbidden());
        }

        @Test
        public void wellKnown() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("test_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/stats*", CType.ROLES);

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(subject.hasClusterPrivilege(ctx().roles("test_role").get(), "cluster:monitor/nodes/stats"), isAllowed());
            assertThat(
                subject.hasClusterPrivilege(ctx().roles("other_role").get(), "cluster:monitor/nodes/stats"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/stats"))
            );
            assertThat(
                subject.hasClusterPrivilege(ctx().roles("test_role").get(), "cluster:monitor/nodes/other"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/other"))
            );
        }

        @Test
        public void notWellKnown() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("test_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/stats*", CType.ROLES);

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(
                subject.hasClusterPrivilege(ctx().roles("test_role").get(), "cluster:monitor/nodes/stats/somethingnotwellknown"),
                isAllowed()
            );
            assertThat(
                subject.hasClusterPrivilege(ctx().roles("other_role").get(), "cluster:monitor/nodes/stats/somethingnotwellknown"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/stats/somethingnotwellknown"))
            );
            assertThat(
                subject.hasClusterPrivilege(ctx().roles("test_role").get(), "cluster:monitor/nodes/something/else"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/something/else"))
            );
        }

        @Test
        public void wildcard() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("test_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - '*'", CType.ROLES);

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(subject.hasClusterPrivilege(ctx().roles("test_role").get(), "cluster:whatever"), isAllowed());
            assertThat(
                subject.hasClusterPrivilege(ctx().roles("other_role").get(), "cluster:whatever"),
                isForbidden(missingPrivileges("cluster:whatever"))
            );
        }

        @Test
        public void explicit_wellKnown() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("non_explicit_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - '*'\n" + //
                "explicit_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/stats\n" + //
                "semi_explicit_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/stats*\n", //
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(subject.hasExplicitClusterPrivilege(ctx().roles("explicit_role").get(), "cluster:monitor/nodes/stats"), isAllowed());
            assertThat(
                subject.hasExplicitClusterPrivilege(ctx().roles("semi_explicit_role").get(), "cluster:monitor/nodes/stats"),
                isAllowed()
            );
            assertThat(
                subject.hasExplicitClusterPrivilege(ctx().roles("non_explicit_role").get(), "cluster:monitor/nodes/stats"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/stats"))
            );
            assertThat(
                subject.hasExplicitClusterPrivilege(ctx().roles("other_role").get(), "cluster:monitor/nodes/stats"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/stats"))
            );
        }

        @Test
        public void explicit_notWellKnown() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("non_explicit_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - '*'\n" + //
                "explicit_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/notwellknown\n" + //
                "semi_explicit_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/*\n", //
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(
                subject.hasExplicitClusterPrivilege(ctx().roles("explicit_role").get(), "cluster:monitor/nodes/notwellknown"),
                isAllowed()
            );
            assertThat(
                subject.hasExplicitClusterPrivilege(ctx().roles("semi_explicit_role").get(), "cluster:monitor/nodes/notwellknown"),
                isAllowed()
            );
            assertThat(
                subject.hasExplicitClusterPrivilege(ctx().roles("non_explicit_role").get(), "cluster:monitor/nodes/notwellknown"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/notwellknown"))
            );
            assertThat(
                subject.hasExplicitClusterPrivilege(ctx().roles("other_role").get(), "cluster:monitor/nodes/notwellknown"),
                isForbidden(missingPrivileges("cluster:monitor/nodes/notwellknown"))
            );
        }

        @Test
        public void hasAny_wellKnown() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("test_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/stats*", CType.ROLES);

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(
                subject.hasAnyClusterPrivilege(ctx().roles("test_role").get(), ImmutableSet.of("cluster:monitor/nodes/stats")),
                isAllowed()
            );
            assertThat(
                subject.hasAnyClusterPrivilege(
                    ctx().roles("test_role").get(),
                    ImmutableSet.of("cluster:monitor/nodes/foo", "cluster:monitor/nodes/stats")
                ),
                isAllowed()
            );

            assertThat(
                subject.hasAnyClusterPrivilege(ctx().roles("other_role").get(), ImmutableSet.of("cluster:monitor/nodes/stats")),
                isForbidden(missingPrivileges("cluster:monitor/nodes/stats"))
            );
            assertThat(
                subject.hasAnyClusterPrivilege(ctx().roles("test_role").get(), ImmutableSet.of("cluster:monitor/nodes/other")),
                isForbidden(missingPrivileges("cluster:monitor/nodes/other"))
            );
        }

        @Test
        public void hasAny_notWellKnown() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("test_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - cluster:monitor/nodes/*", CType.ROLES);

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(
                subject.hasAnyClusterPrivilege(ctx().roles("test_role").get(), ImmutableSet.of("cluster:monitor/nodes/notwellknown")),
                isAllowed()
            );
            assertThat(
                subject.hasAnyClusterPrivilege(
                    ctx().roles("test_role").get(),
                    ImmutableSet.of("cluster:monitor/other", "cluster:monitor/nodes/notwellknown")
                ),
                isAllowed()
            );

            assertThat(
                subject.hasAnyClusterPrivilege(ctx().roles("other_role").get(), ImmutableSet.of("cluster:monitor/nodes/notwellknown")),
                isForbidden(missingPrivileges("cluster:monitor/nodes/notwellknown"))
            );
            assertThat(
                subject.hasAnyClusterPrivilege(ctx().roles("test_role").get(), ImmutableSet.of("cluster:monitor/other")),
                isForbidden(missingPrivileges("cluster:monitor/other"))
            );
            assertThat(
                subject.hasAnyClusterPrivilege(
                    ctx().roles("test_role").get(),
                    ImmutableSet.of("cluster:monitor/other", "cluster:monitor/yetanother")
                ),
                isForbidden()
            );
        }

        @Test
        public void hasAny_wildcard() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("test_role:\n" + //
                "  cluster_permissions:\n" + //
                "  - '*'", CType.ROLES);

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            assertThat(subject.hasAnyClusterPrivilege(ctx().roles("test_role").get(), ImmutableSet.of("cluster:whatever")), isAllowed());

            assertThat(
                subject.hasAnyClusterPrivilege(ctx().roles("other_role").get(), ImmutableSet.of("cluster:whatever")),
                isForbidden(missingPrivileges("cluster:whatever"))
            );
        }
    }

    /**
     * Tests for index privileges. This class contains two parameterized test suites, first for indices and aliases,
     * second for data streams.
     * <p>
     * Both test suites use parameters to create a 3-dimensional test case space to make sure all code paths are covered.
     * <p>
     * The dimensions are (see also the params() methods):
     * <ol>
     * <li>1. roles.yml; index patterns: Different usages of patterns, wildcards and constant names.
     * <li>2. roles.yml; action patterns: Well known actions vs non-well known actions combined with use of patterns vs use of constant action names
     * <li>3. Statefulness: Shall the data structures from ActionPrivileges.StatefulIndexPrivileges be used or not
     * </ol>
     * As so many different situations need to be tested, the test oracle method covers() is used to verify the results.
     */
    public static class IndexPrivileges {

        @RunWith(Parameterized.class)
        public static class IndicesAndAliases {
            final ActionSpec actionSpec;
            final IndexSpec indexSpec;
            final SecurityDynamicConfiguration<RoleV7> roles;
            final String primaryAction;
            final ImmutableSet<String> requiredActions;
            final ImmutableSet<String> otherActions;
            final RoleBasedActionPrivileges subject;

            @Test
            public void positive_full() throws Exception {
                PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(
                    ctx().roles("test_role").attr("attrs.dept_no", "a11").indexMetadata(INDEX_METADATA).get(),
                    requiredActions,
                    resolved("index_a11")
                );
                assertThat(result, isAllowed());
            }

            @Test
            public void positive_partial() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(ctx, requiredActions, resolved("index_a11", "index_a12"));

                if (covers(ctx, "index_a11", "index_a12")) {
                    assertThat(result, isAllowed());
                } else if (covers(ctx, "index_a11")) {
                    assertThat(result, isPartiallyOk("index_a11"));
                } else {
                    assertThat(result, isForbidden(missingPrivileges(requiredActions)));
                }
            }

            @Test
            public void positive_partial2() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(
                    ctx,
                    requiredActions,
                    resolved("index_a11", "index_a12", "index_b1")
                );

                if (covers(ctx, "index_a11", "index_a12", "index_b1")) {
                    assertThat(result, isAllowed());
                } else if (covers(ctx, "index_a11", "index_a12")) {
                    assertThat(result, isPartiallyOk("index_a11", "index_a12"));
                } else if (covers(ctx, "index_a11")) {
                    assertThat(result, isPartiallyOk("index_a11"));
                } else {
                    assertThat(result, isForbidden(missingPrivileges(requiredActions)));
                }
            }

            @Test
            public void positive_noLocal() throws Exception {
                ResolvedIndices resolved = ResolvedIndices.of(Collections.emptySet())
                    .withRemoteIndices(
                        Map.of(
                            "remote",
                            new OriginalIndices(new String[] { "a" }, IndicesOptions.STRICT_SINGLE_INDEX_NO_EXPAND_FORBID_CLOSED)
                        )
                    );
                PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(
                    ctx().roles("test_role").indexMetadata(INDEX_METADATA).get(),
                    requiredActions,
                    resolved
                );
                assertThat(result, isAllowed());
            }

            @Test
            public void negative_wrongRole() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("other_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(ctx, requiredActions, resolved("index_a11"));
                assertThat(result, isForbidden(missingPrivileges(requiredActions)));
            }

            @Test
            public void negative_wrongAction() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").attr("attrs.dept_no", "a11").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(ctx, otherActions, resolved("index_a11"));

                if (actionSpec.givenPrivs.contains("*")) {
                    assertThat(result, isAllowed());
                } else {
                    assertThat(result, isForbidden(missingPrivileges(otherActions)));
                }
            }

            private boolean covers(PrivilegesEvaluationContext ctx, String... indices) {
                for (String index : indices) {
                    if (!indexSpec.covers(ctx.getUser(), index)) {
                        return false;
                    }
                }
                return true;
            }

            @Parameterized.Parameters(name = "{0};  actions: {1};  {2}")
            public static Collection<Object[]> params() {
                List<Object[]> result = new ArrayList<>();

                for (IndexSpec indexSpec : Arrays.asList(
                    new IndexSpec().givenIndexPrivs("*"), //
                    new IndexSpec().givenIndexPrivs("index_*"), //
                    new IndexSpec().givenIndexPrivs("index_a11"), //
                    new IndexSpec().givenIndexPrivs("index_a1*"), //
                    new IndexSpec().givenIndexPrivs("index_${attrs.dept_no}"), //
                    new IndexSpec().givenIndexPrivs("alias_a1*") //
                )) {
                    for (ActionSpec actionSpec : Arrays.asList(
                        new ActionSpec("wildcard")//
                            .givenPrivs("*")
                            .requiredPrivs("indices:data/read/search"), //
                        new ActionSpec("constant, well known")//
                            .givenPrivs("indices:data/read/search")
                            .requiredPrivs("indices:data/read/search"), //
                        new ActionSpec("pattern, well known")//
                            .givenPrivs("indices:data/read/*")
                            .requiredPrivs("indices:data/read/search"), //
                        new ActionSpec("pattern, well known, two required privs")//
                            .givenPrivs("indices:data/read/*")
                            .requiredPrivs("indices:data/read/search", "indices:data/read/get"), //
                        new ActionSpec("constant, non well known")//
                            .givenPrivs("indices:unknown/unwell")
                            .requiredPrivs("indices:unknown/unwell"), //
                        new ActionSpec("pattern, non well known")//
                            .givenPrivs("indices:unknown/*")
                            .requiredPrivs("indices:unknown/unwell"), //
                        new ActionSpec("pattern, non well known, two required privs")//
                            .givenPrivs("indices:unknown/*")
                            .requiredPrivs("indices:unknown/unwell", "indices:unknown/notatall")//

                    )) {
                        for (Statefulness statefulness : Statefulness.values()) {
                            result.add(new Object[] { indexSpec, actionSpec, statefulness });
                        }
                    }
                }
                return result;
            }

            public IndicesAndAliases(IndexSpec indexSpec, ActionSpec actionSpec, Statefulness statefulness) throws Exception {
                this.indexSpec = indexSpec;
                this.actionSpec = actionSpec;
                this.roles = indexSpec.toRolesConfig(actionSpec);

                this.primaryAction = actionSpec.primaryAction;
                this.requiredActions = actionSpec.requiredPrivs;

                this.otherActions = actionSpec.wellKnownActions
                    ? ImmutableSet.of("indices:data/write/update")
                    : ImmutableSet.of("indices:foobar/unknown");
                this.indexSpec.indexMetadata = INDEX_METADATA.getIndicesLookup();

                Settings settings = Settings.EMPTY;
                if (statefulness == Statefulness.STATEFUL_LIMITED) {
                    settings = Settings.builder()
                        .put(
                            RoleBasedActionPrivileges.PRECOMPUTED_PRIVILEGES_MAX_HEAP_SIZE.getKey(),
                            new ByteSizeValue(10, ByteSizeUnit.BYTES)
                        )
                        .build();
                }

                this.subject = createSubject(roles, FlattenedActionGroups.EMPTY, settings);

                if (statefulness == Statefulness.STATEFUL || statefulness == Statefulness.STATEFUL_LIMITED) {
                    this.subject.updateStatefulIndexPrivileges(INDEX_METADATA.getIndicesLookup(), 1);
                }
            }

            final static Metadata INDEX_METADATA = //
                indices("index_a11", "index_a12", "index_a21", "index_a22", "index_b1", "index_b2")//
                    .alias("alias_a")
                    .of("index_a11", "index_a12", "index_a21", "index_a22")//
                    .alias("alias_a1")
                    .of("index_a11", "index_a12")//
                    .alias("alias_a2")
                    .of("index_a21", "index_a22")//
                    .alias("alias_b")
                    .of("index_b1", "index_b2")//
                    .build();

            static ResolvedIndices resolved(String... indices) {
                return ResolvedIndices.of(indices);
            }

        }

        @RunWith(Parameterized.class)
        public static class DataStreams {
            final ActionSpec actionSpec;
            final IndexSpec indexSpec;
            final SecurityDynamicConfiguration<RoleV7> roles;
            final String primaryAction;
            final ImmutableSet<String> requiredActions;
            final ImmutableSet<String> otherActions;
            final Statefulness statefulness;

            @Test
            public void positive_full() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject(false).hasIndexPrivilege(ctx, requiredActions, resolved("data_stream_a11"));
                if (covers(ctx, "data_stream_a11")) {
                    assertThat(result, isAllowed());
                } else {
                    assertThat(result, isForbidden(missingPrivileges(requiredActions)));
                }
            }

            @Test
            public void positive_full_breakDownAliases() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject(true).hasIndexPrivilege(ctx, requiredActions, resolved("data_stream_a11"));
                if (covers(ctx, "data_stream_a11")) {
                    assertThat(result, isAllowed());
                } else if (covers(ctx, ".ds-data_stream_a11")) {
                    assertThat(result, isAllowed());
                } else {
                    assertThat(result, isForbidden(missingPrivileges(requiredActions)));
                }
            }

            @Test
            public void positive_partial() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject(false).hasIndexPrivilege(
                    ctx,
                    requiredActions,
                    resolved("data_stream_a11", "data_stream_a12")
                );

                if (covers(ctx, "data_stream_a11", "data_stream_a12")) {
                    assertThat(result, isAllowed());
                } else if (covers(ctx, "data_stream_a11")) {
                    assertThat(result, isPartiallyOk("data_stream_a11"));
                } else {
                    assertThat(result, isForbidden(missingPrivileges(requiredActions)));
                }
            }

            @Test
            public void positive_partial_breakDownAliases() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject(true).hasIndexPrivilege(
                    ctx,
                    requiredActions,
                    resolved("data_stream_a11", "data_stream_a12")
                );

                if (covers(ctx, "data_stream_a11", "data_stream_a12")) {
                    assertThat(result, isAllowed());
                } else if (covers(ctx, "data_stream_a11")) {
                    assertThat(result, isPartiallyOk("data_stream_a11"));
                } else if (covers(ctx, ".ds-data_stream_a11")) {
                    assertThat(result, isPartiallyOk("data_stream_a11"));
                } else {
                    assertThat(result, isForbidden(missingPrivileges(requiredActions)));
                }
            }

            @Test
            public void negative_wrongRole() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("other_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject(false).hasIndexPrivilege(ctx, requiredActions, resolved("data_stream_a11"));
                assertThat(result, isForbidden(missingPrivileges(requiredActions)));
            }

            @Test
            public void negative_wrongAction() throws Exception {
                PrivilegesEvaluationContext ctx = ctx().roles("test_role").indexMetadata(INDEX_METADATA).get();
                PrivilegesEvaluatorResponse result = subject(false).hasIndexPrivilege(ctx, otherActions, resolved("data_stream_a11"));
                assertThat(result, isForbidden(missingPrivileges(otherActions)));
            }

            private boolean covers(PrivilegesEvaluationContext ctx, String... indices) {
                for (String index : indices) {
                    if (!indexSpec.covers(ctx.getUser(), index)) {
                        return false;
                    }
                }
                return true;
            }

            @Parameterized.Parameters(name = "{0};  actions: {1};  {2}")
            public static Collection<Object[]> params() {
                List<Object[]> result = new ArrayList<>();

                for (IndexSpec indexSpec : Arrays.asList(
                    new IndexSpec().givenIndexPrivs("*"), //
                    new IndexSpec().givenIndexPrivs("data_stream_*"), //
                    new IndexSpec().givenIndexPrivs("data_stream_a11"), //
                    new IndexSpec().givenIndexPrivs("data_stream_a1*"), //
                    new IndexSpec().givenIndexPrivs("data_stream_${attrs.dept_no}"), //
                    new IndexSpec().givenIndexPrivs(".ds-data_stream_a11*") //
                )) {
                    for (ActionSpec actionSpec : Arrays.asList(
                        new ActionSpec("constant, well known")//
                            .givenPrivs("indices:data/read/search")
                            .requiredPrivs("indices:data/read/search"), //
                        new ActionSpec("pattern, well known")//
                            .givenPrivs("indices:data/read/*")
                            .requiredPrivs("indices:data/read/search"), //
                        new ActionSpec("pattern, well known, two required privs")//
                            .givenPrivs("indices:data/read/*")
                            .requiredPrivs("indices:data/read/search", "indices:data/read/get"), //
                        new ActionSpec("constant, non well known")//
                            .givenPrivs("indices:unknown/unwell")
                            .requiredPrivs("indices:unknown/unwell"), //
                        new ActionSpec("pattern, non well known")//
                            .givenPrivs("indices:unknown/*")
                            .requiredPrivs("indices:unknown/unwell"), //
                        new ActionSpec("pattern, non well known, two required privs")//
                            .givenPrivs("indices:unknown/*")
                            .requiredPrivs("indices:unknown/unwell", "indices:unknown/notatall")//

                    )) {
                        for (Statefulness statefulness : Statefulness.values()) {
                            result.add(new Object[] { indexSpec, actionSpec, statefulness });
                        }
                    }
                }
                return result;
            }

            public DataStreams(IndexSpec indexSpec, ActionSpec actionSpec, Statefulness statefulness) throws Exception {
                this.indexSpec = indexSpec;
                this.actionSpec = actionSpec;
                this.roles = indexSpec.toRolesConfig(actionSpec);

                this.primaryAction = actionSpec.primaryAction;
                this.requiredActions = actionSpec.requiredPrivs;

                this.otherActions = actionSpec.wellKnownActions
                    ? ImmutableSet.of("indices:data/write/update")
                    : ImmutableSet.of("indices:foobar/unknown");
                this.indexSpec.indexMetadata = INDEX_METADATA.getIndicesLookup();
                this.statefulness = statefulness;
            }

            private RoleBasedActionPrivileges subject(boolean breakDownAliases) {
                Settings settings = Settings.EMPTY;
                if (statefulness == Statefulness.STATEFUL_LIMITED) {
                    settings = Settings.builder()
                        .put(
                            RoleBasedActionPrivileges.PRECOMPUTED_PRIVILEGES_MAX_HEAP_SIZE.getKey(),
                            new ByteSizeValue(10, ByteSizeUnit.BYTES)
                        )
                        .build();
                }

                RoleBasedActionPrivileges result = new RoleBasedActionPrivileges(
                    new CompiledRoles(roles, FlattenedActionGroups.EMPTY, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),
                    RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
                    settings,
                    breakDownAliases
                );
                if (statefulness == Statefulness.STATEFUL || statefulness == Statefulness.STATEFUL_LIMITED) {
                    result.updateStatefulIndexPrivileges(INDEX_METADATA.getIndicesLookup(), 1);
                }

                return result;
            }

            final static Metadata INDEX_METADATA = //
                dataStreams("data_stream_a11", "data_stream_a12", "data_stream_a21", "data_stream_a22", "data_stream_b1", "data_stream_b2")
                    .build();

            static ResolvedIndices resolved(String... indices) {
                return ResolvedIndices.of(indices);
            }
        }

        static class IndexSpec {
            ImmutableList<String> givenIndexPrivs = ImmutableList.of();
            boolean wildcardPrivs;
            Map<String, IndexAbstraction> indexMetadata;

            IndexSpec() {}

            IndexSpec givenIndexPrivs(String... indexPatterns) {
                this.givenIndexPrivs = ImmutableList.copyOf(indexPatterns);
                this.wildcardPrivs = this.givenIndexPrivs.contains("*");
                return this;
            }

            boolean covers(User user, String index) {
                if (this.wildcardPrivs) {
                    return true;
                }

                for (String givenIndexPriv : this.givenIndexPrivs) {
                    if (givenIndexPriv.contains("${")) {
                        for (Map.Entry<String, String> entry : user.getCustomAttributesMap().entrySet()) {
                            givenIndexPriv = givenIndexPriv.replace("${" + entry.getKey() + "}", entry.getValue());
                        }
                    }

                    if (givenIndexPriv.endsWith("*")) {
                        if (index.startsWith(givenIndexPriv.substring(0, givenIndexPriv.length() - 1))) {
                            return true;
                        }

                        for (IndexAbstraction indexAbstraction : indexMetadata.values()) {
                            if ((indexAbstraction instanceof IndexAbstraction.Alias
                                || indexAbstraction instanceof IndexAbstraction.DataStream)
                                && indexAbstraction.getName().startsWith(givenIndexPriv.substring(0, givenIndexPriv.length() - 1))) {
                                if (indexAbstraction.getIndices().stream().anyMatch(i -> i.getIndex().getName().equals(index))) {
                                    return true;
                                }
                            }
                        }
                    } else if (givenIndexPrivs.contains("*")) {
                        // For simplicity, we only allow a sub-set of patterns. We assume here that the WildcardMatcher
                        // class fulfills all other cases correctly as per its contract
                        throw new RuntimeException("The tests only support index patterns with * at the end");
                    } else {
                        if (index.equals(givenIndexPriv)) {
                            return true;
                        }

                        IndexAbstraction indexAbstraction = indexMetadata.get(index);

                        if (indexAbstraction instanceof IndexAbstraction.Alias || indexAbstraction instanceof IndexAbstraction.DataStream) {
                            if (indexAbstraction.getIndices().stream().anyMatch(i -> i.getIndex().getName().equals(index))) {
                                return true;
                            }
                        }
                    }
                }

                return false;
            }

            SecurityDynamicConfiguration<RoleV7> toRolesConfig(ActionSpec actionSpec) {
                return SecurityDynamicConfiguration.fromMap(
                    ImmutableMap.of(
                        "test_role",
                        ImmutableMap.of(
                            "index_permissions",
                            Arrays.asList(ImmutableMap.of("index_patterns", this.givenIndexPrivs, "allowed_actions", actionSpec.givenPrivs))
                        )
                    ),
                    CType.ROLES
                );
            }

            @Override
            public String toString() {
                return this.givenIndexPrivs.stream().collect(Collectors.joining(","));
            }
        }

        static class ActionSpec {
            String name;
            ImmutableList<String> givenPrivs;
            ImmutableSet<String> requiredPrivs;
            String primaryAction;
            boolean wellKnownActions;

            ActionSpec(String name) {
                super();
                this.name = name;
            }

            ActionSpec givenPrivs(String... actions) {
                this.givenPrivs = ImmutableList.copyOf(actions);
                return this;
            }

            ActionSpec requiredPrivs(String... requiredPrivs) {
                this.requiredPrivs = ImmutableSet.copyOf(requiredPrivs);
                this.primaryAction = requiredPrivs[0];
                this.wellKnownActions = this.requiredPrivs.stream().anyMatch(a -> WellKnownActions.INDEX_ACTIONS.contains(a));
                return this;
            }

            @Override
            public String toString() {
                return name;
            }
        }

        enum Statefulness {
            STATEFUL,
            STATEFUL_LIMITED,
            NON_STATEFUL
        }
    }

    public static class Misc {
        @Test
        public void relevantOnly_closed() throws Exception {
            SortedMap<String, IndexAbstraction> metadata = indices("index_open_1", "index_open_2")//
                .index("index_closed", IndexMetadata.State.CLOSE)
                .build()
                .getIndicesLookup();

            assertNotNull("Original metadata contains index_open_1", metadata.get("index_open_1"));
            assertNotNull("Original metadata contains index_closed", metadata.get("index_closed"));

            Map<String, IndexAbstraction> filteredMetadata = RoleBasedActionPrivileges.StatefulIndexPrivileges.relevantOnly(
                metadata,
                i -> false
            );

            assertNotNull("Filtered metadata contains index_open_1", filteredMetadata.get("index_open_1"));
            assertNull("Filtered metadata does not contain index_closed", filteredMetadata.get("index_closed"));
        }

        @Test
        public void relevantOnly_dataStreamBackingIndices() throws Exception {
            SortedMap<String, IndexAbstraction> metadata = dataStreams("data_stream_1").build().getIndicesLookup();

            assertNotNull("Original metadata contains backing index", metadata.get(".ds-data_stream_1-000001"));
            assertNotNull("Original metadata contains data stream", metadata.get("data_stream_1"));

            Map<String, IndexAbstraction> filteredMetadata = RoleBasedActionPrivileges.StatefulIndexPrivileges.relevantOnly(
                metadata,
                i -> false
            );

            assertNull("Filtered metadata does not contain backing index", filteredMetadata.get(".ds-data_stream_1-000001"));
            assertNotNull("Filtered metadata contains data stream", filteredMetadata.get("data_stream_1"));
        }

        @Test
        public void backingIndexToDataStream() {
            Map<String, IndexAbstraction> metadata = indices("index").dataStream("data_stream").build().getIndicesLookup();

            assertEquals("index", RoleBasedActionPrivileges.StatefulIndexPrivileges.backingIndexToDataStream("index", metadata));
            assertEquals(
                "data_stream",
                RoleBasedActionPrivileges.StatefulIndexPrivileges.backingIndexToDataStream(".ds-data_stream-000001", metadata)
            );
            assertEquals(
                "non_existing",
                RoleBasedActionPrivileges.StatefulIndexPrivileges.backingIndexToDataStream("non_existing", metadata)
            );
        }

        @Test
        public void hasIndexPrivilege_errors() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "role_with_errors:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['/invalid_regex_with_attr${user.name}\\/']\n"
                    + "    allowed_actions: ['indices:some_action*', 'indices:data/write/index']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(
                ctx().roles("role_with_errors").get(),
                Set.of("indices:some_action", "indices:data/write/index"),
                ResolvedIndices.of("any_index")
            );
            assertThat(result, isForbidden());
            assertTrue(result.hasEvaluationExceptions());
            assertTrue(
                "Result mentions role_with_errors: " + result.getEvaluationExceptionInfo(),
                result.getEvaluationExceptionInfo()
                    .contains("Error while evaluating dynamic index pattern: /invalid_regex_with_attr${user.name}\\/")
            );
        }

        @Test
        public void hasExplicitIndexPrivilege_positive() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['test_index']\n"
                    + "    allowed_actions: ['system:admin/system_index']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            PrivilegesEvaluatorResponse result = subject.hasExplicitIndexPrivilege(
                ctx().roles("test_role").get(),
                Set.of("system:admin/system_index"),
                ResolvedIndices.of("test_index")
            );
            assertThat(result, isAllowed());
        }

        @Test
        public void hasExplicitIndexPrivilege_positive_wildcard() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['test_index']\n"
                    + "    allowed_actions: ['system:admin/system_index*']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            PrivilegesEvaluatorResponse result = subject.hasExplicitIndexPrivilege(
                ctx().roles("test_role").get(),
                Set.of("system:admin/system_index"),
                ResolvedIndices.of("test_index")
            );
            assertThat(result, isAllowed());
        }

        @Test
        public void hasExplicitIndexPrivilege_noWildcard() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n" + "  index_permissions:\n" + "  - index_patterns: ['test_index']\n" + "    allowed_actions: ['*']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            PrivilegesEvaluatorResponse result = subject.hasExplicitIndexPrivilege(
                ctx().roles("test_role").get(),
                Set.of("system:admin/system_index"),
                ResolvedIndices.of("test_index")
            );
            assertThat(result, isForbidden());
        }

        @Test
        public void hasExplicitIndexPrivilege_negative_wrongAction() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['test_index']\n"
                    + "    allowed_actions: ['system:admin/system*']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            PrivilegesEvaluatorResponse result = subject.hasExplicitIndexPrivilege(
                ctx().roles("test_role").get(),
                Set.of("system:admin/system_foo"),
                ResolvedIndices.of("test_index")
            );
            assertThat(result, isForbidden());
        }

        @Test
        public void hasExplicitIndexPrivilege_errors() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "role_with_errors:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['/invalid_regex_with_attr${user.name}\\/']\n"
                    + "    allowed_actions: ['system:admin/system_index*']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            PrivilegesEvaluatorResponse result = subject.hasExplicitIndexPrivilege(
                ctx().roles("role_with_errors").get(),
                Set.of("system:admin/system_index"),
                ResolvedIndices.of("any_index")
            );
            assertThat(result, isForbidden());
            assertTrue(result.hasEvaluationExceptions());
            assertTrue(
                "Result mentions role_with_errors: " + result.getEvaluationExceptionInfo(),
                result.getEvaluationExceptionInfo().contains("Error while evaluating role role_with_errors")
            );
        }

        @Test
        public void aliasesOnDataStreamBackingIndices() throws Exception {
            // We create a meta data object with a data stream ds_a. Implicitly, the utility method will create
            // the backing indices ".ds-ds_a-000001", ".ds-ds_a-000002" and ".ds-ds_a-000003".
            // Additionally, we create an alias which only contains ".ds-ds_a-000001", but not the other backing indices.
            Metadata metadata = dataStreams("ds_a").alias("alias_a").of(".ds-ds_a-000001").build();
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['alias_a']\n"
                    + "    allowed_actions: ['indices:data/write/index']",
                CType.ROLES
            );
            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);
            subject.updateStatefulIndexPrivileges(metadata.getIndicesLookup(), 2);

            PrivilegesEvaluatorResponse resultForIndexCoveredByAlias = subject.hasIndexPrivilege(
                ctx().roles("role").indexMetadata(metadata).get(),
                Set.of("indices:data/write/index"),
                ResolvedIndices.of(".ds-ds_a-000001")
            );
            assertThat(resultForIndexCoveredByAlias, isAllowed());

            PrivilegesEvaluatorResponse resultForIndexNotCoveredByAlias = subject.hasIndexPrivilege(
                ctx().roles("role").indexMetadata(metadata).get(),
                Set.of("indices:data/write/index"),
                ResolvedIndices.of(".ds-ds_a-000002")
            );
            assertThat(resultForIndexNotCoveredByAlias, isForbidden());
        }

        @Test
        public void restrictToAlias_alias() throws Exception {
            Metadata metadata = indices("other_index").alias("view_a").of("index_a1").alias("all_a").of("index_a1", "other_index").build();
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "view_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['view_a*']\n"
                    + "    restrict_to_alias: true\n"
                    + "    allowed_actions: ['indices:data/read/search']\n"
                    + "alias_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['view_a*']\n"
                    + "    allowed_actions: ['indices:data/read/search']\n"
                    + "all_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['all_a']\n"
                    + "    allowed_actions: ['indices:data/read/search']\n"
                    + "view_and_other_index_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['view_a']\n"
                    + "    restrict_to_alias: true\n"
                    + "    allowed_actions: ['indices:data/read/search']\n"
                    + "  - index_patterns: ['other_index']\n"
                    + "    allowed_actions: ['indices:data/read/search']\n"
                    + "view_and_member_index_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['view_a']\n"
                    + "    restrict_to_alias: true\n"
                    + "    allowed_actions: ['indices:data/read/search']\n"
                    + "  - index_patterns: ['index_a1']\n"
                    + "    allowed_actions: ['indices:data/read/*']",
                CType.ROLES
            );
            // Covers both the precomputed privileges and the privileges computed per request
            for (boolean precomputed : new boolean[] { true, false }) {
                RoleBasedActionPrivileges subject = restrictToAliasSubject(roles, metadata, precomputed);

                assertThat(hasPrivilege(subject, metadata, SEARCH, "view_a", "view_role"), isAllowed());
                assertThat(hasPrivilege(subject, metadata, SEARCH, "index_a1", "view_role"), isForbidden());
                // Without restrict_to_alias, the same index permission covers the member index
                assertThat(hasPrivilege(subject, metadata, SEARCH, "index_a1", "alias_role"), isAllowed());
                // A permission with restrict_to_alias also removes the member index from the permissions of other roles
                assertThat(hasPrivilege(subject, metadata, SEARCH, "index_a1", "view_role", "alias_role"), isForbidden());
                assertThat(hasPrivilege(subject, metadata, SEARCH, "view_a", "view_role", "alias_role"), isAllowed());
                // Other aliases over the member index are not available either
                assertThat(hasPrivilege(subject, metadata, SEARCH, "all_a", "all_role"), isAllowed());
                assertThat(hasPrivilege(subject, metadata, SEARCH, "all_a", "view_role", "all_role"), isForbidden());
                // Another index permission of the same role still covers other indices
                assertThat(hasPrivilege(subject, metadata, SEARCH, "view_a", "view_and_other_index_role"), isAllowed());
                assertThat(hasPrivilege(subject, metadata, SEARCH, "other_index", "view_and_other_index_role"), isAllowed());
                assertThat(hasPrivilege(subject, metadata, SEARCH, "index_a1", "view_and_other_index_role"), isForbidden());
                // The member index stays covered for actions that the permission with restrict_to_alias does not grant
                assertThat(hasPrivilege(subject, metadata, SEARCH, "index_a1", "view_and_member_index_role"), isForbidden());
                assertThat(hasPrivilege(subject, metadata, "indices:data/read/get", "index_a1", "view_and_member_index_role"), isAllowed());
            }
        }

        @Test
        public void restrictToAlias_dataStream() throws Exception {
            Metadata metadata = dataStreams("ds_a").build();
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "view_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['ds_a']\n"
                    + "    restrict_to_alias: true\n"
                    + "    allowed_actions: ['indices:data/read/search']\n"
                    + "ds_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['ds_a']\n"
                    + "    allowed_actions: ['indices:data/read/search']",
                CType.ROLES
            );

            for (boolean precomputed : new boolean[] { true, false }) {
                RoleBasedActionPrivileges subject = restrictToAliasSubject(roles, metadata, precomputed);

                assertThat(hasPrivilege(subject, metadata, SEARCH, "ds_a", "view_role"), isAllowed());
                assertThat(hasPrivilege(subject, metadata, SEARCH, ".ds-ds_a-000001", "view_role"), isForbidden());
                assertThat(hasPrivilege(subject, metadata, SEARCH, ".ds-ds_a-000001", "ds_role"), isAllowed());
                assertThat(hasPrivilege(subject, metadata, SEARCH, ".ds-ds_a-000001", "view_role", "ds_role"), isForbidden());
            }
        }

        @Test
        public void restrictToAlias_actionPattern() throws Exception {
            Metadata metadata = indices("other_index").alias("view_a").of("index_a1").build();
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "view_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['view_a']\n"
                    + "    restrict_to_alias: true\n"
                    + "    allowed_actions: ['indices:data/read/*']",
                CType.ROLES
            );
            // A well-known action and an action that is not well-known, so that both action pattern paths are used
            for (String action : List.of("indices:data/read/search", "indices:data/read/not_well_known")) {
                for (boolean precomputed : new boolean[] { true, false }) {
                    RoleBasedActionPrivileges subject = restrictToAliasSubject(roles, metadata, precomputed);

                    assertThat(hasPrivilege(subject, metadata, action, "view_a", "view_role"), isAllowed());
                    assertThat(hasPrivilege(subject, metadata, action, "index_a1", "view_role"), isForbidden());
                }
            }
        }

        private static final String SEARCH = "indices:data/read/search";

        private static RoleBasedActionPrivileges restrictToAliasSubject(
            SecurityDynamicConfiguration<RoleV7> roles,
            Metadata metadata,
            boolean precomputed
        ) {
            RoleBasedActionPrivileges subject = createSubject(
                roles,
                FlattenedActionGroups.EMPTY,
                Settings.builder().put(RoleBasedActionPrivileges.PRECOMPUTED_PRIVILEGES_ENABLED.getKey(), precomputed).build()
            );
            subject.updateStatefulIndexPrivileges(metadata.getIndicesLookup(), 1);
            return subject;
        }

        private static PrivilegesEvaluatorResponse hasPrivilege(
            RoleBasedActionPrivileges subject,
            Metadata metadata,
            String action,
            String index,
            String... roles
        ) {
            return subject.hasIndexPrivilege(ctx().roles(roles).indexMetadata(metadata).get(), Set.of(action), ResolvedIndices.of(index));
        }

        @Test
        public void statefulDisabled() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n" + "  index_permissions:\n" + "  - index_patterns: ['test_*']\n" + "    allowed_actions: ['indices:*']",
                CType.ROLES
            );
            SortedMap<String, IndexAbstraction> metadata = indices("test_1", "test_2", "test_3")//
                .build()
                .getIndicesLookup();

            RoleBasedActionPrivileges subject = createSubject(
                roles,
                FlattenedActionGroups.EMPTY,
                Settings.builder().put(RoleBasedActionPrivileges.PRECOMPUTED_PRIVILEGES_ENABLED.getKey(), false).build()
            );
            subject.updateStatefulIndexPrivileges(metadata, 1);
            assertEquals(0, subject.getEstimatedStatefulIndexByteSize());
        }

        /**
         * Tests the behavior of hasIndexPrivilege when the resolved indices are empty.
         */
        @Test
        public void hasIndexPrivilegeEmptyResolvedIndices() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n"
                    + "  index_permissions:\n"
                    + "  - index_patterns: ['test_index*']\n"
                    + "    allowed_actions: ['indices:monitor/recovery']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(
                ctx().clusterState(ClusterState.EMPTY_STATE).roles("test_role").get(),
                ImmutableSet.of("indices:monitor/recovery"),
                ResolvedIndices.of(Collections.emptySet())
            );
            assertThat(result, isAllowed());
        }

        @Test
        public void specialIndexProtection_indicesRequiringSpecialRoles() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n" + "  index_permissions:\n" + "  - index_patterns: ['test_*']\n" + "    allowed_actions: ['*']",
                CType.ROLES
            );

            RoleBasedActionPrivileges subject = new RoleBasedActionPrivileges(
                new CompiledRoles(roles, FlattenedActionGroups.EMPTY, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),

                new RuntimeOptimizedActionPrivileges.SpecialIndexProtection(
                    null,
                    null,
                    new RuntimeOptimizedActionPrivileges.SpecialIndexProtection.IndicesNeedingSpecialRoles(
                        true,
                        i -> i.startsWith("test_index_protected"),
                        r -> r.equals("special_role")
                    )
                ),
                Settings.EMPTY,
                false
            );

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(
                ctx().roles("test_role").get(),
                Set.of("system:admin/system_index"),
                ResolvedIndices.of("test_index", "test_index_protected_1")
            );
            assertThat(result, isPartiallyOk("test_index"));
        }

        @Test
        public void specialIndexProtection_indicesRequiringSpecialRoles_onAlias() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml(
                "test_role:\n" + "  index_permissions:\n" + "  - index_patterns: ['test_*']\n" + "    allowed_actions: ['*']",
                CType.ROLES
            );
            Metadata metadata = indices("test_index").alias("alias_with_protected_index").of("test_index_protected_1").build();

            RoleBasedActionPrivileges subject = new RoleBasedActionPrivileges(
                new CompiledRoles(roles, FlattenedActionGroups.EMPTY, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),

                new RuntimeOptimizedActionPrivileges.SpecialIndexProtection(
                    null,
                    null,
                    new RuntimeOptimizedActionPrivileges.SpecialIndexProtection.IndicesNeedingSpecialRoles(
                        true,
                        i -> i.startsWith("test_index_protected"),
                        r -> r.equals("special_role")
                    )
                ),
                Settings.EMPTY,
                false
            );

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilege(
                ctx().roles("test_role").indexMetadata(metadata).get(),
                Set.of("system:admin/system_index"),
                ResolvedIndices.of("test_index", "alias_with_protected_index")
            );
            assertThat(result, isPartiallyOk("test_index"));
        }

        @Test
        public void hasIndexPrivilegeForAnyIndex_positive() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("""
                test_role:
                  index_permissions:
                  - index_patterns: ['test_index']
                    allowed_actions: ['indices:data/write/index']""", CType.ROLES);

            RoleBasedActionPrivileges subject = new RoleBasedActionPrivileges(
                new CompiledRoles(roles, FlattenedActionGroups.EMPTY, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),

                RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
                Settings.EMPTY,
                false
            );

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilegeForAnyIndex(
                ctx().roles("test_role").get(),
                Set.of("indices:data/write/index")
            );
            assertThat(result, isAllowed());
        }

        @Test
        public void hasIndexPrivilegeForAnyIndex_positive_pattern() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("""
                test_role:
                  index_permissions:
                  - index_patterns: ['test_index']
                    allowed_actions: ['indices:data/write/*']""", CType.ROLES);

            RoleBasedActionPrivileges subject = new RoleBasedActionPrivileges(
                new CompiledRoles(roles, FlattenedActionGroups.EMPTY, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),

                RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
                Settings.EMPTY,
                false
            );

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilegeForAnyIndex(
                ctx().roles("test_role").get(),
                Set.of("indices:data/write/some_other_action")
            );
            assertThat(result, isAllowed());
        }

        @Test
        public void hasIndexPrivilegeForAnyIndex_negative() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("""
                test_role:
                  index_permissions:
                  - index_patterns: ['test_index']
                    allowed_actions: ['indices:data/write/index']""", CType.ROLES);

            RoleBasedActionPrivileges subject = new RoleBasedActionPrivileges(
                new CompiledRoles(roles, FlattenedActionGroups.EMPTY, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),

                RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
                Settings.EMPTY,
                false
            );

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilegeForAnyIndex(
                ctx().roles("test_role").get(),
                Set.of("indices:data/read/index")
            );
            assertThat(result, isForbidden());
        }

        @Test
        public void hasIndexPrivilegeForAnyIndex_negative_pattern() throws Exception {
            SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("""
                test_role:
                  index_permissions:
                  - index_patterns: ['test_index']
                    allowed_actions: ['indices:data/write/*']""", CType.ROLES);

            RoleBasedActionPrivileges subject = new RoleBasedActionPrivileges(
                new CompiledRoles(roles, FlattenedActionGroups.EMPTY, NamedXContentRegistry.EMPTY, FieldMasking.Config.DEFAULT, false),

                RuntimeOptimizedActionPrivileges.SpecialIndexProtection.NONE,
                Settings.EMPTY,
                false
            );

            PrivilegesEvaluatorResponse result = subject.hasIndexPrivilegeForAnyIndex(
                ctx().roles("test_role").get(),
                Set.of("indices:data/read/some_other_action")
            );
            assertThat(result, isForbidden());
        }
    }

    /**
     * Verifies that the heap size used by StatefulIndexPrivileges stays within expected bounds.
     */
    @RunWith(Parameterized.class)
    public static class StatefulIndexPrivilegesHeapSize {

        final SortedMap<String, IndexAbstraction> indices;
        final SecurityDynamicConfiguration<RoleV7> roles;
        final int expectedEstimatedNumberOfBytes;

        @Test
        public void estimatedSize() throws Exception {
            RoleBasedActionPrivileges subject = createSubject(roles, FlattenedActionGroups.EMPTY, Settings.EMPTY);

            subject.updateStatefulIndexPrivileges(indices, 1);

            int lowerBound = (int) (expectedEstimatedNumberOfBytes * 0.9);
            int upperBound = (int) (expectedEstimatedNumberOfBytes * 1.1);

            int actualEstimatedNumberOfBytes = subject.getEstimatedStatefulIndexByteSize();

            assertTrue(
                "estimatedNumberOfBytes: " + lowerBound + " < " + actualEstimatedNumberOfBytes + " < " + upperBound,
                lowerBound < actualEstimatedNumberOfBytes && actualEstimatedNumberOfBytes < upperBound
            );
        }

        public StatefulIndexPrivilegesHeapSize(int numberOfIndices, int numberOfRoles, int expectedEstimatedNumberOfBytes) {
            this.indices = createIndices(numberOfIndices);
            this.roles = createRoles(numberOfRoles, numberOfIndices);
            this.expectedEstimatedNumberOfBytes = expectedEstimatedNumberOfBytes;
        }

        @Parameterized.Parameters(name = "{0} indices; {1} roles; estimated number of bytes: {2}")
        public static Collection<Object[]> params() {
            List<Object[]> result = new ArrayList<>();

            // indices; roles; expected number of bytes
            result.add(new Object[] { 100, 10, 10_000 });
            result.add(new Object[] { 100, 100, 13_000 });
            result.add(new Object[] { 100, 1000, 26_000 });

            result.add(new Object[] { 1000, 10, 92_000 });
            result.add(new Object[] { 1000, 100, 94_000 });
            result.add(new Object[] { 1000, 1000, 112_000 });

            result.add(new Object[] { 10_000, 10, 890_000 });
            result.add(new Object[] { 10_000, 100, 930_000 });

            return result;
        }

        static SortedMap<String, IndexAbstraction> createIndices(int numberOfIndices) {
            String[] names = new String[numberOfIndices];

            for (int i = 0; i < numberOfIndices; i++) {
                names[i] = "index_" + i;
            }

            return MockIndexMetadataBuilder.indices(names).build().getIndicesLookup();
        }

        static SecurityDynamicConfiguration<RoleV7> createRoles(int numberOfRoles, int numberOfIndices) {
            Random random = new Random(1);
            Map<String, Object> rolesDocument = new HashMap<>();
            List<String> allowedActions = Arrays.asList(
                "indices:data/read*",
                "indices:admin/mappings/fields/get*",
                "indices:admin/resolve/index",
                "indices:data/write*",
                "indices:admin/mapping/put"
            );

            for (int i = 0; i < numberOfRoles; i++) {
                List<String> indexPatterns = new ArrayList<>();
                int numberOfIndexPatterns = Math.min(
                    (int) ((Math.abs(random.nextGaussian() + 0.3)) * 0.5 * numberOfIndices),
                    numberOfIndices
                );

                int numberOfIndexPatterns10th = numberOfIndexPatterns / 10;

                if (numberOfIndexPatterns10th > 0) {
                    for (int k = 0; k < numberOfIndexPatterns10th; k++) {
                        indexPatterns.add("index_" + random.nextInt(numberOfIndices / 10) + "*");
                    }
                } else {
                    for (int k = 0; k < numberOfIndexPatterns; k++) {
                        indexPatterns.add("index_" + random.nextInt(numberOfIndices));
                    }
                }

                Map<String, Object> roleDocument = ImmutableMap.of(
                    "index_permissions",
                    Arrays.asList(ImmutableMap.of("index_patterns", indexPatterns, "allowed_actions", allowedActions))
                );

                rolesDocument.put("role_" + i, roleDocument);
            }

            return SecurityDynamicConfiguration.fromMap(rolesDocument, CType.ROLES);
        }
    }
}
