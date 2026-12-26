/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlsfls;

import java.util.Map;
import java.util.stream.IntStream;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.transport.client.Client;

import static org.opensearch.security.dlsfls.DlsAliasTest.CARDIOLOGY;
import static org.opensearch.security.dlsfls.DlsAliasTest.assertHits;
import static org.opensearch.security.dlsfls.DlsAliasTest.createDeptIndex;
import static org.opensearch.security.dlsfls.DlsAliasTest.reader;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

/**
 * Checks that the filter-level DLS query for a search over many indices stays within the boolean clause limit. The limit is set
 * to 5, and the alias {@code many} points to 8 indices; each index has 3 cardiology and 5 oncology documents.
 */
public class DlsManyIndicesTest {
    private static final String[] INDICES = IntStream.range(0, 8).mapToObj(i -> "idx_" + i).toArray(String[]::new);

    private static final User RULE_ON_ONE_INDEX = new User("rule_on_one_index").roles(
        reader("term_rule_on_idx_0").dls(CARDIOLOGY).on("idx_0"),
        reader("no_rule_on_other_indices").on("idx_1", "idx_2", "idx_3", "idx_4", "idx_5", "idx_6", "idx_7")
    );
    private static final User RULE_ON_ALL_INDICES = new User("rule_on_all_indices").roles(
        reader("term_rule_on_idx_pattern").dls(CARDIOLOGY).on("idx_*")
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(RULE_ON_ONE_INDEX, RULE_ON_ALL_INDICES)
        .nodeSettings(Map.of(ConfigConstants.SECURITY_DLS_MODE, "filter_level", "indices.query.bool.max_clause_count", 5))
        .build();

    @BeforeClass
    public static void createIndices() {
        try (Client client = cluster.getInternalNodeClient()) {
            for (String index : INDICES) {
                createDeptIndex(client, index);
            }
            client.admin().indices().prepareAliases().addAlias(INDICES, "many").get();
        }
    }

    @Test
    public void manyIndicesWithoutRule() {
        // idx_0: 3 cardiology; idx_1 to idx_7: all 8 each
        assertHits(cluster, RULE_ON_ONE_INDEX, "59", "many", "idx_*");
    }

    @Test
    public void manyIndicesWithTheSameRule() {
        // 3 cardiology in each of the 8 indices
        assertHits(cluster, RULE_ON_ALL_INDICES, "24", "many", "idx_*");
    }
}
