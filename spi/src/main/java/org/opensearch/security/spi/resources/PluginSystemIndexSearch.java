/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.spi.resources;

import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.identity.Subject;
import org.opensearch.transport.client.Client;

/**
 * Lets a plugin search every document of its own system indices as its plugin subject.
 *
 * <p>With resource sharing enabled, a search that the plugin subject sends to a resource index returns only the
 * resources that the authenticated user can see. Some plugin checks must see every document, for example a check
 * that no resource uses a name yet. Such a check calls {@link #searchAllDocuments}:
 *
 * <pre>{@code
 * PluginSystemIndexSearch.searchAllDocuments(pluginSubject, client, searchRequest, listener);
 * }</pre>
 *
 * <p>The security plugin includes all documents only when the search runs as the plugin subject and every index it
 * searches is a local system index that the same plugin registered. All other searches return what they return
 * without it. Use the results only for the plugin's own decision, such as whether a name is used, and do not return
 * the documents to the user.
 */
public final class PluginSystemIndexSearch {

    /**
     * Name of the transient that asks for all documents of the plugin's own system indices. Set it only through
     * {@link #searchAllDocuments}, which limits it to one search.
     */
    public static final String ALL_DOCUMENTS = "plugins_security_resource_sharing_all_documents";

    private PluginSystemIndexSearch() {}

    /**
     * Runs one search as the plugin subject that includes every document of the plugin's own system indices. The
     * listener runs in the caller's context, so the searches that it sends are restricted as usual.
     *
     * @param pluginSubject the subject that the security plugin assigned to the plugin
     * @param client a client that sends requests with the current thread context, not a client that runs as a subject
     * @param request the search, which must target only the plugin's own system indices
     * @param listener receives the search response in the caller's context
     */
    public static void searchAllDocuments(
        Subject pluginSubject,
        Client client,
        SearchRequest request,
        ActionListener<SearchResponse> listener
    ) {
        ThreadContext threadContext = client.threadPool().getThreadContext();
        try (ThreadContext.StoredContext callerContext = threadContext.newStoredContext(false)) {
            pluginSubject.runAs(() -> {
                threadContext.putTransient(ALL_DOCUMENTS, Boolean.TRUE);
                client.search(request, ActionListener.runBefore(listener, callerContext::restore));
            });
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
