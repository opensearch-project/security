/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package org.opensearch.sample.utils;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionType;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.identity.Subject;
import org.opensearch.security.spi.resources.PluginSystemIndexSearch;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.FilterClient;

/**
 * A special client for executing transport actions as this plugin's system subject.
 */
public class PluginClient extends FilterClient {

    private static final Logger logger = LogManager.getLogger(PluginClient.class);

    private Subject subject;

    public PluginClient(Client delegate) {
        super(delegate);
    }

    public PluginClient(Client delegate, Subject subject) {
        super(delegate);
        this.subject = subject;
    }

    public void setSubject(Subject subject) {
        this.subject = subject;
    }

    @Override
    protected <Request extends ActionRequest, Response extends ActionResponse> void doExecute(
        ActionType<Response> action,
        Request request,
        ActionListener<Response> listener
    ) {
        executeAsSubject(action, request, listener, false);
    }

    /**
     * Searches as this plugin's subject and includes every document of the plugin's own system indices, also those that
     * the authenticated user cannot see. Use it only for checks that must see all resources.
     *
     * @param request the search, which must target only this plugin's system indices
     * @param listener receives the search response
     */
    public void searchAllDocuments(SearchRequest request, ActionListener<SearchResponse> listener) {
        executeAsSubject(SearchAction.INSTANCE, request, listener, true);
    }

    private <Request extends ActionRequest, Response extends ActionResponse> void executeAsSubject(
        ActionType<Response> action,
        Request request,
        ActionListener<Response> listener,
        boolean allDocuments
    ) {
        if (subject == null) {
            throw new IllegalStateException("PluginClient is not initialized.");
        }
        ThreadContext threadContext = threadPool().getThreadContext();
        try (ThreadContext.StoredContext ctx = threadContext.newStoredContext(false)) {
            subject.runAs(() -> {
                logger.info("Running transport action with subject: {}", subject.getPrincipal().getName());
                if (allDocuments) {
                    threadContext.putTransient(PluginSystemIndexSearch.ALL_DOCUMENTS, Boolean.TRUE);
                }
                super.doExecute(action, request, ActionListener.runBefore(listener, ctx::restore));
            });
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
