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
package org.opensearch.security.privileges.actionlevel.nextgen;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.junit.Rule;
import org.junit.Test;

import org.opensearch.Version;
import org.opensearch.action.admin.cluster.shards.ClusterSearchShardsRequest;
import org.opensearch.action.admin.cluster.snapshots.restore.RestoreSnapshotAction;
import org.opensearch.action.admin.cluster.snapshots.restore.RestoreSnapshotRequest;
import org.opensearch.action.bulk.BulkItemRequest;
import org.opensearch.action.bulk.BulkShardRequest;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.logging.Loggers;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auditlog.NullAuditLog;
import org.opensearch.security.privileges.CompiledRoles;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.PrivilegesEvaluationException;
import org.opensearch.security.privileges.PrivilegesEvaluator;
import org.opensearch.security.privileges.PrivilegesEvaluatorResponse;
import org.opensearch.security.privileges.RoleMapper;
import org.opensearch.security.privileges.actionlevel.SubjectBasedActionPrivileges;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.securityconf.FlattenedActionGroups;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.RoleV7;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.security.support.SnapshotRestoreHelper;
import org.opensearch.security.user.User;
import org.opensearch.test.framework.log.LogsRule;

import com.selectivem.collections.CheckTable;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.privileges.PrivilegeEvaluatorResponseMatcher.isAllowed;
import static org.opensearch.security.privileges.PrivilegeEvaluatorResponseMatcher.isForbidden;
import static org.opensearch.security.privileges.PrivilegeEvaluatorResponseMatcher.reason;
import static org.opensearch.security.util.MockIndexMetadataBuilder.indices;
import static org.opensearch.security.util.MockPrivilegeEvaluationContextBuilder.ctx;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class PrivilegesEvaluatorImplTest {
    @Rule
    public LogsRule logsRule = new LogsRule(PrivilegesEvaluatorImpl.class.getName());

    @Test
    public void evaluate_universallyDeniedActions() throws Exception {
        PrivilegesEvaluatorImpl subject = createSubject(
            Settings.builder()
                .putList(
                    "plugins.security.privileges_evaluation.actions.universally_denied_actions",
                    "cluster:allowed/but_denied/something"
                )
                .build()
        );
        assertThat(
            subject.evaluate(
                ctx().actionPrivileges(subject.getActionPrivileges()).roles("test_role").action("cluster:allowed/something").get()
            ),
            isAllowed()
        );
        assertThat(
            subject.evaluate(
                ctx().actionPrivileges(subject.getActionPrivileges())
                    .roles("test_role")
                    .action("cluster:allowed/but_denied/something")
                    .get()
            ),
            isForbidden()
        );
    }

    @Test
    public void evaluate_serviceAccountUserDenied() throws Exception {
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        assertThat(
            subject.evaluate(ctx().actionPrivileges(subject.getActionPrivileges()).roles("test_role").action("cluster:allowed/x").get()),
            isAllowed()
        );
        assertThat(
            subject.evaluate(
                ctx().actionPrivileges(subject.getActionPrivileges())
                    .roles("test_role")
                    .attr("attr.internal.service", "true")
                    .action("cluster:allowed/x")
                    .get()
            ),
            isForbidden(reason("User is a service account which does not have access to any cluster action"))
        );
    }

    @Test
    public void createContext_pluginUser() throws Exception {
        SubjectBasedActionPrivileges.PrivilegeSpecification pluginPrivileges = new SubjectBasedActionPrivileges.PrivilegeSpecification(
            SecurityDynamicConfiguration.fromYaml("""
                only_role:
                   cluster_permissions:
                   - 'cluster:allowed_for_plugin/*'
                """, CType.ROLES).getCEntry("only_role"),
            index -> false
        );
        PrivilegesEvaluatorImpl subject = createSubject(
            Settings.EMPTY,
            PrivilegesEvaluator.DynamicDependencies.EMPTY.with(Map.of("plugin:test", pluginPrivileges))
        );
        assertThat(subject.evaluate(subject.createContext(new User("plugin:test"), "cluster:allowed_for_plugin/x")), isAllowed());
        assertThat(subject.evaluate(subject.createContext(new User("plugin:test"), "cluster:allowed/x")), isForbidden());
    }

    @Test
    public void logPrivilegeEvaluationResult_allowed() throws Exception {
        Level initialLevel = LogManager.getLogger(PrivilegesEvaluatorImpl.class).getLevel();
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        SearchRequest request = new SearchRequest("index_a");
        PrivilegesEvaluationContext ctx = ctx().actionPrivileges(subject.getActionPrivileges())
            .action("indices:test/test")
            .request(request)
            .get();
        try {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), Level.DEBUG);
            subject.logPrivilegeEvaluationResult(ctx, PrivilegesEvaluatorResponse.ok(), "index");
            logsRule.assertThatContain("Allowing index action because all privileges are present.");
        } finally {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), initialLevel);
        }
    }

    @Test
    public void logPrivilegeEvaluationResult_allowedWithExceptions() throws Exception {
        Level initialLevel = LogManager.getLogger(PrivilegesEvaluatorImpl.class).getLevel();
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        SearchRequest request = new SearchRequest("index_a");
        PrivilegesEvaluationContext ctx = ctx().actionPrivileges(subject.getActionPrivileges())
            .action("indices:test/test")
            .request(request)
            .get();
        try {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), Level.DEBUG);
            subject.logPrivilegeEvaluationResult(
                ctx,
                PrivilegesEvaluatorResponse.ok()
                    .evaluationExceptions(List.of(new PrivilegesEvaluationException("Test evaluation exception", new RuntimeException()))),
                "index"
            );
            logsRule.assertThatContain("Allowing index action, but: There were errors during privilege evaluation");
        } finally {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), initialLevel);
        }
    }

    @Test
    public void logPrivilegeEvaluationResult_partiallyAllowed() throws Exception {
        Level initialLevel = LogManager.getLogger(PrivilegesEvaluatorImpl.class).getLevel();
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        SearchRequest request = new SearchRequest("index_a");
        PrivilegesEvaluationContext ctx = ctx().actionPrivileges(subject.getActionPrivileges())
            .action("indices:test/test")
            .request(request)
            .get();
        try {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), Level.DEBUG);
            CheckTable<String, String> checkTable = CheckTable.create(Set.of("index_a", "index_b"), "indices:test/test");
            checkTable.check("index_b", "indices:test/test");
            subject.logPrivilegeEvaluationResult(
                ctx,
                PrivilegesEvaluatorResponse.ok()
                    .reason("Only allowed for a sub-set of indices")
                    .originalResult(PrivilegesEvaluatorResponse.partiallyOk(checkTable.getCompleteRows(), checkTable)),
                "index"
            );
            logsRule.assertThatContain("Allowing index action, but: Only allowed for a sub-set of indices");
            logsRule.assertThatContain("index_a| MISSING");
        } finally {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), initialLevel);
        }
    }

    @Test
    public void logPrivilegeEvaluationResult_insufficient() throws Exception {
        Level initialLevel = LogManager.getLogger(PrivilegesEvaluatorImpl.class).getLevel();
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        SearchRequest request = new SearchRequest("index_a");
        PrivilegesEvaluationContext ctx = ctx().actionPrivileges(subject.getActionPrivileges())
            .action("indices:test/test")
            .request(request)
            .get();
        try {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), Level.DEBUG);
            subject.logPrivilegeEvaluationResult(
                ctx,
                PrivilegesEvaluatorResponse.insufficient("indices:test/test").reason("test reason"),
                "index"
            );
            logsRule.assertThatContain("Not allowing index action: test reason");
        } finally {
            Loggers.setLevel(LogManager.getLogger(PrivilegesEvaluatorImpl.class), initialLevel);
        }
    }

    @Test
    public void handleRestoreSnapshot_notClusterManager_deferredToClusterManager() throws Exception {
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        PrivilegesEvaluatorResponse response = subject.handleRestoreSnapshot(
            ctx().actionPrivileges(subject.getActionPrivileges()).roles("test_role").action(RestoreSnapshotAction.NAME).get(),
            new RestoreSnapshotRequest("repository", "snapshot")
        );
        assertThat(response, isAllowed());
        assertThat(response.isDeferredToClusterManager(), equalTo(true));
    }

    @Test
    public void handleRestoreSnapshot_clusterManager_notDeferred() throws Exception {
        PrivilegesEvaluatorImpl subject = createClusterManagerSubject();
        RestoreSnapshotRequest request = new RestoreSnapshotRequest("repository", "snapshot");

        // The snapshot is read from the repository only on the cluster manager, so its indices are given here
        try (MockedStatic<SnapshotRestoreHelper> helper = Mockito.mockStatic(SnapshotRestoreHelper.class, Mockito.CALLS_REAL_METHODS)) {
            helper.when(() -> SnapshotRestoreHelper.resolveOriginalIndices(request)).thenReturn(List.of("index_a1"));

            PrivilegesEvaluatorResponse response = subject.handleRestoreSnapshot(restoreContext(subject), request);
            assertThat(response, isAllowed());
            assertThat(response.isDeferredToClusterManager(), equalTo(false));
        }
    }

    @Test
    public void handleRestoreSnapshot_securityIndex_forbidden() throws Exception {
        AuditLog auditLog = mock(AuditLog.class);
        PrivilegesEvaluatorImpl subject = createClusterManagerSubject(auditLog);
        RestoreSnapshotRequest request = new RestoreSnapshotRequest("repository", "snapshot");

        try (MockedStatic<SnapshotRestoreHelper> helper = Mockito.mockStatic(SnapshotRestoreHelper.class, Mockito.CALLS_REAL_METHODS)) {
            helper.when(() -> SnapshotRestoreHelper.resolveOriginalIndices(request)).thenReturn(List.of(".opendistro_security"));

            assertThat(subject.handleRestoreSnapshot(restoreContext(subject), request), isForbidden());
            verify(auditLog).logSecurityIndexAttempt(request, RestoreSnapshotAction.NAME, null);
        }
    }

    @Test
    public void handleRestoreSnapshot_securityIndex_renamed_forbidden() throws Exception {
        AuditLog auditLog = mock(AuditLog.class);
        PrivilegesEvaluatorImpl subject = createClusterManagerSubject(auditLog);
        RestoreSnapshotRequest request = new RestoreSnapshotRequest("repository", "snapshot").renamePattern("^\\.opendistro_security$")
            .renameReplacement("index_a1");

        try (MockedStatic<SnapshotRestoreHelper> helper = Mockito.mockStatic(SnapshotRestoreHelper.class, Mockito.CALLS_REAL_METHODS)) {
            helper.when(() -> SnapshotRestoreHelper.resolveOriginalIndices(request)).thenReturn(List.of(".opendistro_security"));

            assertThat(subject.handleRestoreSnapshot(restoreContext(subject), request), isForbidden());
            verify(auditLog).logSecurityIndexAttempt(request, RestoreSnapshotAction.NAME, null);
        }
    }

    @Test
    public void handleRestoreSnapshot_regularIndex_renamed_allowed() throws Exception {
        AuditLog auditLog = mock(AuditLog.class);
        PrivilegesEvaluatorImpl subject = createClusterManagerSubject(auditLog);
        RestoreSnapshotRequest request = new RestoreSnapshotRequest("repository", "snapshot").renamePattern("^index_b1$")
            .renameReplacement("index_a1");

        try (MockedStatic<SnapshotRestoreHelper> helper = Mockito.mockStatic(SnapshotRestoreHelper.class, Mockito.CALLS_REAL_METHODS)) {
            helper.when(() -> SnapshotRestoreHelper.resolveOriginalIndices(request)).thenReturn(List.of("index_b1"));

            assertThat(subject.handleRestoreSnapshot(restoreContext(subject), request), isAllowed());
            verify(auditLog, never()).logSecurityIndexAttempt(any(), any(), any());
        }
    }

    @Test
    public void handleRestoreSnapshot_includeGlobalState_forbidden() throws Exception {
        AuditLog auditLog = mock(AuditLog.class);
        PrivilegesEvaluatorImpl subject = createClusterManagerSubject(auditLog);
        RestoreSnapshotRequest request = new RestoreSnapshotRequest("repository", "snapshot").includeGlobalState(true);

        // The snapshot is not read: the request is refused before any index is resolved
        assertThat(subject.handleRestoreSnapshot(restoreContext(subject), request), isForbidden());
        verify(auditLog).logSecurityIndexAttempt(request, RestoreSnapshotAction.NAME, null);
    }

    @Test
    public void handleRestoreSnapshot_snapshotNotFound_forbidden() throws Exception {
        PrivilegesEvaluatorImpl subject = createClusterManagerSubject();
        RestoreSnapshotRequest request = new RestoreSnapshotRequest("repository", "snapshot");

        try (MockedStatic<SnapshotRestoreHelper> helper = Mockito.mockStatic(SnapshotRestoreHelper.class, Mockito.CALLS_REAL_METHODS)) {
            helper.when(() -> SnapshotRestoreHelper.resolveOriginalIndices(request)).thenReturn(null);

            assertThat(subject.handleRestoreSnapshot(restoreContext(subject), request), isForbidden());
        }
    }

    private static PrivilegesEvaluatorImpl createClusterManagerSubject() throws Exception {
        return createClusterManagerSubject(new NullAuditLog());
    }

    private static PrivilegesEvaluatorImpl createClusterManagerSubject(AuditLog auditLog) throws Exception {
        DiscoveryNode localNode = new DiscoveryNode("local", new TransportAddress(TransportAddress.META_ADDRESS, 9300), Version.CURRENT);
        DiscoveryNodes nodes = DiscoveryNodes.builder().add(localNode).localNodeId("local").clusterManagerNodeId("local").build();
        return createSubject(Settings.EMPTY, PrivilegesEvaluator.DynamicDependencies.EMPTY, nodes, auditLog);
    }

    private static PrivilegesEvaluationContext restoreContext(PrivilegesEvaluatorImpl subject) {
        return ctx().actionPrivileges(subject.getActionPrivileges())
            .roles("restore_role")
            .action(RestoreSnapshotAction.NAME)
            .indexMetadata(indices("index_a1").build())
            .get();
    }

    @Test
    public void requiredIndexPermissions_defaultSearchRequest() throws Exception {
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        Set<String> result = subject.requiredIndexPermissions(new SearchRequest(), "indices:custom/action");
        assertThat(result, equalTo(Set.of("indices:custom/action")));
    }

    @Test
    public void requiredIndexPermissions_clusterSearchShardsRequest() throws Exception {
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        ClusterSearchShardsRequest request = new ClusterSearchShardsRequest();
        Set<String> result = subject.requiredIndexPermissions(request, "indices:search/shards");
        assertThat(result, equalTo(Set.of("indices:search/shards", SearchAction.NAME)));
    }

    @Test
    public void requiredIndexPermissions_bulkShardRequest() throws Exception {
        PrivilegesEvaluatorImpl subject = createSubject(Settings.EMPTY);
        BulkShardRequest request = Mockito.mock(BulkShardRequest.class);
        when(request.items()).thenReturn(new BulkItemRequest[] { new BulkItemRequest(0, new UpdateRequest("index_a", "1")) });

        Set<String> result = subject.requiredIndexPermissions(request, "indices:bulk/shard");
        assertThat(result, equalTo(Set.of("indices:bulk/shard", org.opensearch.action.update.UpdateAction.NAME)));
    }

    static PrivilegesEvaluatorImpl createSubject(Settings settings) throws Exception {
        return createSubject(settings, PrivilegesEvaluator.DynamicDependencies.EMPTY);
    }

    static PrivilegesEvaluatorImpl createSubject(Settings settings, PrivilegesEvaluator.DynamicDependencies dynamicDependencies)
        throws Exception {
        return createSubject(settings, dynamicDependencies, DiscoveryNodes.EMPTY_NODES);
    }

    static PrivilegesEvaluatorImpl createSubject(
        Settings settings,
        PrivilegesEvaluator.DynamicDependencies dynamicDependencies,
        DiscoveryNodes nodes
    ) throws Exception {
        return createSubject(settings, dynamicDependencies, nodes, new NullAuditLog());
    }

    static PrivilegesEvaluatorImpl createSubject(
        Settings settings,
        PrivilegesEvaluator.DynamicDependencies dynamicDependencies,
        DiscoveryNodes nodes,
        AuditLog auditLog
    ) throws Exception {
        Metadata metadata = indices("index_a1", "index_a2", "index_b1", "index_b2").build();
        ClusterState clusterState = ClusterState.builder(ClusterState.EMPTY_STATE).metadata(metadata).nodes(nodes).build();
        RoleMapper roleMapper = (user, caller) -> user.getRoles();
        SecurityDynamicConfiguration<RoleV7> roles = SecurityDynamicConfiguration.fromYaml("""
            test_role:
               cluster_permissions:
               - 'cluster:allowed/*'
            restore_role:
               index_permissions:
               - index_patterns: ['index_a*']
                 allowed_actions: ['indices:admin/create', 'indices:data/write/index']
            """, CType.ROLES);

        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        IndexNameExpressionResolver indexNameExpressionResolver = new IndexNameExpressionResolver(threadContext);
        CompiledRoles compiledRoles = new CompiledRoles(
            roles,
            FlattenedActionGroups.EMPTY,
            NamedXContentRegistry.EMPTY,
            FieldMasking.Config.DEFAULT,
            false
        );

        return new PrivilegesEvaluatorImpl(
            new PrivilegesEvaluator.CoreDependencies(
                clusterService(),
                () -> clusterState,
                null,
                roleMapper,
                null,
                threadContext,
                auditLog,
                settings,
                indexNameExpressionResolver,
                () -> "unavailable",
                NamedXContentRegistry.EMPTY,
                null
            ),
            dynamicDependencies.with(compiledRoles)
        );
    }

    private static ClusterService clusterService() {
        ClusterService clusterService = Mockito.mock(ClusterService.class);
        when(clusterService.getClusterSettings()).thenReturn(
            new ClusterSettings(Settings.EMPTY, Set.of(SecuritySettings.SYSTEM_INDICES_RESTORE_INDICES_SETTING))
        );
        return clusterService;
    }
}
