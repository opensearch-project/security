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
import java.util.concurrent.ExecutionException;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.action.admin.indices.template.put.PutComposableIndexTemplateAction;
import org.opensearch.action.support.clustermanager.AcknowledgedResponse;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for how {@link InternalOpenSearchDataStreamSink} creates its index template, for the cases in which the
 * initialization of the data stream fails. The initialization fails before the audit message is read, so the tests pass
 * {@code null} as the message.
 *
 * @see InternalOpenSearchSinkIndexTemplateTest for the index sink
 */
public class InternalOpenSearchDataStreamSinkIndexTemplateTest {

    private static final String PREFIX = "plugins.security.audit.config";

    @Mock
    private ClusterService clusterService;
    @Mock
    private ClusterState clusterState;
    @Mock
    private Metadata metadata;
    @Mock
    private Client client;
    @Mock
    private ThreadPool threadPool;
    @Mock
    private ActionFuture<AcknowledgedResponse> putTemplateFuture;

    @Before
    public void setup() {
        MockitoAnnotations.openMocks(this);
        when(clusterService.state()).thenReturn(clusterState);
        when(clusterState.metadata()).thenReturn(metadata);
        when(metadata.templatesV2()).thenReturn(Map.of());
        doReturn(putTemplateFuture).when(client).execute(eq(PutComposableIndexTemplateAction.INSTANCE), any());
    }

    private InternalOpenSearchDataStreamSink sink(Settings sinkSettings) {
        Settings settings = Settings.builder().put(sinkSettings, false).normalizePrefix(PREFIX + ".").build();
        return new InternalOpenSearchDataStreamSink("default", settings, PREFIX, null, client, threadPool, null, clusterService);
    }

    private static Settings enabled() {
        return Settings.builder().put("index_template.enabled", true).build();
    }

    private void verifyTemplatePutOnce() {
        verify(client, times(1)).execute(eq(PutComposableIndexTemplateAction.INSTANCE), any());
    }

    @Test
    public void failsWhenTemplateWithoutMappingsIsNotAcknowledged() throws Exception {
        doReturn(new AcknowledgedResponse(false)).when(putTemplateFuture).get();

        assertThat(sink(Settings.EMPTY).doStore(null), is(false));

        verifyTemplatePutOnce();
    }

    @Test
    public void failsWhenTemplateWithoutMappingsCannotBeCreated() throws Exception {
        when(putTemplateFuture.get()).thenThrow(new ExecutionException(new RuntimeException("template rejected")));

        assertThat(sink(Settings.EMPTY).doStore(null), is(false));

        verifyTemplatePutOnce();
    }

    @Test
    public void failsWhenTemplateWithMappingsIsNotAcknowledged() {
        doReturn(new AcknowledgedResponse(false)).when(putTemplateFuture).actionGet();

        assertThat(sink(enabled()).doStore(null), is(false));

        verifyTemplatePutOnce();
    }

    @Test
    public void failsWhenTemplateWithMappingsCannotBeCreated() {
        when(putTemplateFuture.actionGet()).thenThrow(new RuntimeException("template rejected"));

        assertThat(sink(enabled()).doStore(null), is(false));

        verifyTemplatePutOnce();
    }
}
