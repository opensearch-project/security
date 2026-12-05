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

import org.opensearch.action.admin.cluster.shards.ClusterSearchShardsAction;
import org.opensearch.action.search.SearchAction;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.privileges.PrivilegesConfiguration;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.HeaderHelper;
import org.opensearch.security.user.User;

/**
 * Node global context data for DLS/FLS. The lifecycle of an instance of this class is equal to the lifecycle of a running node.
 */
public class DlsFlsBaseContext {
    private final PrivilegesConfiguration privilegesConfiguration;
    private final ThreadContext threadContext;
    private final AdminDNs adminDNs;

    // Whether date math (now, now-30d/d) is allowed in DLS queries. Backed by the dynamic
    // plugins.security.allow_now_in_dls setting; kept here (node-global, request-independent)
    // and updated by a cluster settings consumer in DlsFlsValveImpl.
    private volatile boolean allowNowInDlsQuery = false;

    public DlsFlsBaseContext(PrivilegesConfiguration privilegesConfiguration, ThreadContext threadContext, AdminDNs adminDNs) {
        this.privilegesConfiguration = privilegesConfiguration;
        this.threadContext = threadContext;
        this.adminDNs = adminDNs;
    }

    /**
     * Returns the PrivilegesEvaluationContext for the current thread. Returns null if the current thread is not
     * associated with a user. This indicates a system action. In these cases, no privilege evaluation should be performed.
     */
    public PrivilegesEvaluationContext getPrivilegesEvaluationContext() {
        if (threadContext.getTransient("tmp_dls_fls_ctx") != null) {
            return threadContext.getTransient("tmp_dls_fls_ctx");
        }
        User user = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);

        if (HeaderHelper.isInternalOrPluginRequest(threadContext) || adminDNs.isAdmin(user)) {
            return null;
        }

        if (user.isApiTokenRequest()) {
            // API token permissions are currently limited to action/index permissions and cannot express DLS, FLS, or
            // field masking rules. Without this branch, the role-based DLS/FLS layer sees no mapped roles for token
            // users and applies a match-none restriction after the token-specific privilege evaluator has allowed the
            // request. TODO: replace this with token-aware DLS/FLS/FM restrictions if those are added to API tokens.
            return null;
        }

        PrivilegesEvaluationContext ctx = this.privilegesConfiguration.privilegesEvaluator().createContext(user, null);
        threadContext.putTransient("tmp_dls_fls_ctx", ctx);
        return ctx;
    }

    public DlsFlsProcessedConfig config() {
        return this.privilegesConfiguration.dlsFlsProcessedConfig();
    }

    public boolean isDlsDoneOnFilterLevel() {
        return threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE) != null;
    }

    /**
     * Returns true if the filter-level DLS marker is present and the given action is one of the requests that the marker
     * was created for, i.e., the search requests of the rewritten search itself. Requests which are issued while a search
     * is processed, such as the get request of a terms lookup, do not inherit the marker.
     */
    public boolean isDlsDoneOnFilterLevelFor(String action) {
        return isDlsDoneOnFilterLevel() && isCoveredByFilterLevelDls(action);
    }

    /**
     * Returns true for the actions which are covered by the filter-level DLS of a search request. A null action is
     * never covered.
     */
    public static boolean isCoveredByFilterLevelDls(String action) {
        return action != null && (action.startsWith(SearchAction.NAME) || action.equals(ClusterSearchShardsAction.NAME));
    }

    public boolean isDlsQueryFilterApplied() {
        return threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED) != null;
    }

    /**
     * Returns true for requests that have raised privileges. This corresponds to the check in SecurityFilter:
     * https://github.com/opensearch-project/security/blob/1c898dcc4a92e8d4aa8b18c3fed761b5f6e52d4f/src/main/java/org/opensearch/security/filter/SecurityFilter.java#L209
     * <p>
     * In earlier versions the check in SecurityFilter would automatically bypass any DLS/FLS logic if it was true,
     * because no DLS/FLS thread context headers were written. As these are no longer used and the DLS/FLS components
     * do the access control checks by themselves, we now need to do that check at these particular locations.
     */
    public boolean isPrivilegedConfigRequest() {
        return "true".equals(HeaderHelper.getSafeFromHeader(threadContext, ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER));
    }

    /**
     * Whether date math (e.g. now, now-30d/d) is currently allowed in DLS queries. Backed by the dynamic
     * plugins.security.allow_now_in_dls setting (which falls back to the deprecated
     * plugins.security.unsupported.allow_now_in_dls key).
     */
    public boolean isAllowNowInDlsQuery() {
        return allowNowInDlsQuery;
    }

    public void setAllowNowInDlsQuery(boolean allowNowInDlsQuery) {
        this.allowNowInDlsQuery = allowNowInDlsQuery;
    }
}
