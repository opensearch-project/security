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
package org.opensearch.security.auditlog.sink;

import java.util.Map;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.action.admin.cluster.state.ClusterStateRequest;
import org.opensearch.action.admin.indices.mapping.get.GetMappingsRequest;
import org.opensearch.cluster.metadata.ComposableIndexTemplate;
import org.opensearch.cluster.metadata.MappingMetadata;
import org.opensearch.test.framework.AuditConfiguration;
import org.opensearch.test.framework.AuditFilters;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.transport.client.Client;

import static java.util.concurrent.TimeUnit.MILLISECONDS;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.awaitility.Awaitility.await;

/**
 * Integration tests for the audit log index template created by {@link InternalOpenSearchDataStreamSink} when
 * {@code plugins.security.audit.config.index_template.enabled} is {@code true}.
 *
 * <p>Shared tests ({@code testPersistsAuditEventsToTarget} and {@code testAuditDocumentContainsMandatoryFields}) are
 * inherited from {@link AbstractInternalOpenSearchSinkIntegrationTest} and verify that audit events are still
 * accepted by the explicitly mapped data stream.</p>
 *
 * @see InternalOpenSearchSinkIntegrationTestIndexTemplate for the same tests of the index sink
 */
public class InternalOpenSearchDataStreamSinkIntegrationTestIndexTemplate extends AbstractInternalOpenSearchSinkIntegrationTest {

    private static final String DATA_STREAM = "opensearch-security-auditlog";

    @ClassRule
    public static final LocalCluster CLUSTER = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .internalAudit(new AuditConfiguration(true).filters(new AuditFilters().enabledRest(true).enabledTransport(false)))
        // After internalAudit, which sets the audit type to internal_opensearch
        .nodeSettings(
            Map.of(
                "plugins.security.audit.type",
                "internal_opensearch_data_stream",
                "plugins.security.audit.config.index_template.enabled",
                true,
                "plugins.security.audit.config.data_stream.template.number_of_shards",
                2
            )
        )
        .build();

    @Override
    LocalCluster cluster() {
        return CLUSTER;
    }

    @Override
    String auditTarget() {
        return DATA_STREAM;
    }

    private void awaitAuditDocument(Client client) {
        generateAuditEvent("_cluster/health");
        await().atMost(10, SECONDS).pollInterval(200, MILLISECONDS).untilAsserted(() -> {
            refreshAuditTarget(client);
            assertThat("At least one audit event must be persisted", countAuditDocs(client), greaterThan(0L));
        });
    }

    /** The sink must create the index template with the data stream, the mappings and the settings of the sink. */
    @Test
    public void testCreatesIndexTemplate() {
        try (Client client = CLUSTER.getInternalNodeClient()) {
            awaitAuditDocument(client);

            ComposableIndexTemplate template = client.admin()
                .cluster()
                .state(new ClusterStateRequest().metadata(true))
                .actionGet()
                .getState()
                .metadata()
                .templatesV2()
                .get(DATA_STREAM);

            assertThat("Index template " + DATA_STREAM + " must exist", template, notNullValue());
            assertThat(template.indexPatterns(), contains(DATA_STREAM));
            assertThat(template.getDataStreamTemplate(), notNullValue());
            assertThat(template.version(), is(AuditLogIndexTemplate.loadMappings().version()));
            assertThat(template.template().settings().get("index.number_of_shards"), is("2"));
            assertThat(template.template().settings().get("index.number_of_replicas"), is("0"));
        }
    }

    /** The backing indices of the data stream must use the explicit mappings instead of dynamically detected ones. */
    @Test
    public void testBackingIndicesUseTemplateMappings() {
        try (Client client = CLUSTER.getInternalNodeClient()) {
            awaitAuditDocument(client);

            assertBackingIndicesMapped(client, 1);
        }
    }

    /** A backing index created by a rollover must use the explicit mappings too. */
    @Test
    public void testBackingIndexAfterRolloverUsesTemplateMappings() {
        try (Client client = CLUSTER.getInternalNodeClient()) {
            awaitAuditDocument(client);

            try (TestRestClient restClient = CLUSTER.getRestClient(CLUSTER.getAdminCertificate())) {
                assertThat(restClient.post(DATA_STREAM + "/_rollover").getStatusCode(), is(200));
            }

            awaitAuditDocument(client);

            assertBackingIndicesMapped(client, 2);
        }
    }

    @SuppressWarnings("unchecked")
    private void assertBackingIndicesMapped(Client client, int minBackingIndices) {
        Map<String, MappingMetadata> mappings = client.admin()
            .indices()
            .getMappings(new GetMappingsRequest().indices(DATA_STREAM))
            .actionGet()
            .mappings();
        assertThat("Backing indices of the data stream", mappings.size(), greaterThan(minBackingIndices - 1));

        for (Map.Entry<String, MappingMetadata> entry : mappings.entrySet()) {
            Map<String, Object> properties = (Map<String, Object>) entry.getValue().sourceAsMap().get("properties");
            assertThat(entry.getKey(), ((Map<String, Object>) properties.get("audit_category")).get("type"), is("keyword"));
            assertThat(entry.getKey(), ((Map<String, Object>) properties.get("audit_node_host_address")).get("type"), is("ip"));
            assertThat(entry.getKey(), ((Map<String, Object>) properties.get("@timestamp")).get("type"), is("date"));
        }
    }
}
