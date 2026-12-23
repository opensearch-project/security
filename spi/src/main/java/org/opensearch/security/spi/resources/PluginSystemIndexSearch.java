/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.spi.resources;

/**
 * Lets a plugin search every document of its own system indices as its plugin subject.
 *
 * <p>With resource sharing enabled, a search that the plugin subject sends to a resource index returns only the
 * resources that the authenticated user can see. Some plugin checks must see every document, for example a check
 * that no resource uses a name yet. To ask for all documents, put the transient {@link #ALL_DOCUMENTS} with the value
 * {@link Boolean#TRUE} in the thread context inside {@code PluginSubject.runAs}, after the subject is set and before
 * the search is sent:
 *
 * <pre>{@code
 * pluginSubject.runAs(() -> {
 *     threadContext.putTransient(PluginSystemIndexSearch.ALL_DOCUMENTS, Boolean.TRUE);
 *     client.search(searchRequest, listener);
 * });
 * }</pre>
 *
 * <p>The security plugin uses the value only when the search runs as the plugin subject and every index it searches
 * is a local system index that the same plugin registered. All other searches return what they return without it. Use
 * the results only for the plugin's own decision, such as whether a name is used, and do not return the documents to
 * the user.
 */
public final class PluginSystemIndexSearch {

    /**
     * Name of the transient that asks for all documents of the plugin's own system indices.
     */
    public static final String ALL_DOCUMENTS = "plugins_security_resource_sharing_all_documents";

    private PluginSystemIndexSearch() {}
}
