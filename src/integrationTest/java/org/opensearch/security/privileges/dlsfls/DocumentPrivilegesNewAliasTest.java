/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.privileges.dlsfls;

import org.junit.Test;

import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.common.settings.Settings;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.security.privileges.CompiledRoles;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.privileges.actionlevel.RoleBasedActionPrivileges;
import org.opensearch.security.securityconf.FlattenedActionGroups;
import org.opensearch.test.framework.TestSecurityConfig;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.opensearch.security.util.MockIndexMetadataBuilder.indices;
import static org.opensearch.security.util.MockPrivilegeEvaluationContextBuilder.ctx;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Checks that DLS and FLS rules on an alias apply to its member index when the alias was created after the stateful rules
 * were built.
 */
public class DocumentPrivilegesNewAliasTest {
    private static final Metadata BEFORE_ALIAS = indices("idx_a", "idx_b").build();
    private static final Metadata WITH_ALIAS = indices("idx_a", "idx_b").alias("al").of("idx_a").build();
    private static final Settings PRECOMPUTED = Settings.builder()
        .put(RoleBasedActionPrivileges.PRECOMPUTED_PRIVILEGES_ENABLED.getKey(), true)
        .build();

    @Test
    public void dlsRuleOnAliasCreatedAfterStatefulRulesApplies() throws Exception {
        TestSecurityConfig.Role role = new TestSecurityConfig.Role("rule_on_al").indexPermissions("read")
            .dls(QueryBuilders.termQuery("dept", "cardiology"))
            .on("al");
        DocumentPrivileges subject = new DocumentPrivileges(
            compiledRoles(role),
            BEFORE_ALIAS.getIndicesLookup(),
            DocumentPrivilegesTest.xContentRegistry,
            PRECOMPUTED
        );

        assertThat(
            subject.getRestriction(contextWithAlias(role), "idx_a"),
            DocumentPrivilegesTest.isRestricted(DocumentPrivilegesTest.termQuery("dept", "cardiology"))
        );
    }

    @Test
    public void flsRuleOnAliasCreatedAfterStatefulRulesApplies() throws Exception {
        TestSecurityConfig.Role role = new TestSecurityConfig.Role("rule_on_al").indexPermissions("read").fls("~secret").on("al");
        FieldPrivileges subject = new FieldPrivileges(compiledRoles(role), BEFORE_ALIAS.getIndicesLookup(), PRECOMPUTED);

        FieldPrivileges.FlsRule rule = subject.getRestriction(contextWithAlias(role), "idx_a");
        assertFalse("secret should be excluded", rule.isAllowedAssumingParentsAreAllowed("secret"));
        assertTrue("other fields should be allowed", rule.isAllowedAssumingParentsAreAllowed("dept"));
    }

    private static CompiledRoles compiledRoles(TestSecurityConfig.Role role) {
        return new CompiledRoles(
            DocumentPrivilegesTest.roleConfig(role),
            FlattenedActionGroups.EMPTY,
            DocumentPrivilegesTest.xContentRegistry,
            FieldMasking.Config.DEFAULT,
            false
        );
    }

    /** Returns a context for a user with the role, on a cluster state that has the alias. */
    private static PrivilegesEvaluationContext contextWithAlias(TestSecurityConfig.Role role) {
        return ctx().roles(role.getName()).indexMetadata(WITH_ALIAS).get();
    }
}
