/*
 * Copyright 2015-2018 _floragunn_ GmbH
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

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

package org.opensearch.security.filter;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import javax.net.ssl.SSLPeerUnverifiedException;

import com.google.common.collect.ImmutableSet;
import org.apache.http.HttpStatus;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchException;
import org.opensearch.common.UUIDs;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.NamedRoute;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestHandler;
import org.opensearch.rest.RestHeaderDefinition;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestRequestFilter;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.impl.AuditLogImpl;
import org.opensearch.security.auth.BackendRegistry;
import org.opensearch.security.configuration.AdminDNs;
import org.opensearch.security.configuration.CompatConfig;
import org.opensearch.security.dlic.rest.api.AllowlistApiAction;
import org.opensearch.security.privileges.PrivilegesEvaluatorResponse;
import org.opensearch.security.privileges.RestAdminRoles;
import org.opensearch.security.privileges.RestLayerPrivilegesEvaluator;
import org.opensearch.security.privileges.dlsfls.DlsRequestHeadersUtil;
import org.opensearch.security.securityconf.impl.AllowlistingSettings;
import org.opensearch.security.ssl.http.netty.Netty4HttpRequestHeaderVerifier;
import org.opensearch.security.ssl.transport.PrincipalExtractor;
import org.opensearch.security.ssl.util.ExceptionUtils;
import org.opensearch.security.ssl.util.SSLRequestHelper;
import org.opensearch.security.ssl.util.SSLRequestHelper.SSLInfo;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.HTTPHelper;
import org.opensearch.security.user.User;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.node.NodeClient;

import org.greenrobot.eventbus.Subscribe;

import static org.opensearch.security.OpenSearchSecurityPlugin.LEGACY_OPENDISTRO_PREFIX;
import static org.opensearch.security.OpenSearchSecurityPlugin.PLUGINS_PREFIX;
import static org.opensearch.security.support.ConfigConstants.OPENDISTRO_SECURITY_INITIATING_USER;
import static org.opensearch.security.support.ConfigConstants.OPENSEARCH_SECURITY_REQUEST_HEADERS;
import static org.opensearch.security.support.ConfigConstants.SECURITY_PERFORM_PERMISSION_CHECK_PARAM;

public class SecurityRestFilter {

    protected final Logger log = LogManager.getLogger(this.getClass());
    private final BackendRegistry registry;
    private final RestLayerPrivilegesEvaluator evaluator;
    private final AuditLog auditLog;
    private final ThreadContext threadContext;
    private final PrincipalExtractor principalExtractor;
    private final Settings settings;
    private final Path configPath;
    private final CompatConfig compatConfig;
    private final RestAdminRoles restAdminRoles;

    private AllowlistingSettings allowlistingSettings;

    public static final String HEALTH_SUFFIX = "health";
    public static final String WHO_AM_I_SUFFIX = "whoami";

    public static final String REGEX_PATH_PREFIX = "/(" + LEGACY_OPENDISTRO_PREFIX + "|" + PLUGINS_PREFIX + ")/" + "(.*)";
    public static final Pattern PATTERN_PATH_PREFIX = Pattern.compile(REGEX_PATH_PREFIX);

    public SecurityRestFilter(
        final BackendRegistry registry,
        final RestLayerPrivilegesEvaluator evaluator,
        final AuditLog auditLog,
        final ThreadPool threadPool,
        final PrincipalExtractor principalExtractor,
        final Settings settings,
        final Path configPath,
        final CompatConfig compatConfig
    ) {
        super();
        this.registry = registry;
        this.evaluator = evaluator;
        this.auditLog = auditLog;
        this.threadContext = threadPool.getThreadContext();
        this.principalExtractor = principalExtractor;
        this.settings = settings;
        this.configPath = configPath;
        this.compatConfig = compatConfig;
        this.restAdminRoles = new RestAdminRoles(settings);
        this.allowlistingSettings = new AllowlistingSettings();
    }

    class AuthczRestHandler extends DelegatingRestHandler {
        private final AdminDNs adminDNs;
        private final Set<RestHeaderDefinition> headersToCopy;

        public AuthczRestHandler(RestHandler original, AdminDNs adminDNs, Set<RestHeaderDefinition> headersToCopy) {
            super(original);
            this.adminDNs = adminDNs;
            this.headersToCopy = headersToCopy;
        }

        @Override
        public void handleRequest(RestRequest request, RestChannel channel, NodeClient client) throws Exception {
            final Optional<SecurityResponse> maybeSavedResponse = NettyAttribute.popFrom(
                request,
                Netty4HttpRequestHeaderVerifier.EARLY_RESPONSE
            );
            if (maybeSavedResponse.isPresent()) {
                NettyAttribute.clearAttribute(request, Netty4HttpRequestHeaderVerifier.CONTEXT_TO_RESTORE);
                NettyAttribute.clearAttribute(request, Netty4HttpRequestHeaderVerifier.IS_AUTHENTICATED);
                channel.sendResponse(maybeSavedResponse.get().asRestResponse());
                return;
            }

            NettyAttribute.popFrom(request, Netty4HttpRequestHeaderVerifier.CONTEXT_TO_RESTORE).ifPresent(storedContext -> {
                // X_OPAQUE_ID will be overwritten on restore - save to apply after restoring the saved context
                Map<String, String> tmpHeaders = null;
                for (RestHeaderDefinition header : headersToCopy) {
                    final String value = threadContext.getHeader(header.getName());
                    if (value != null) {
                        if (tmpHeaders == null) {
                            tmpHeaders = new HashMap<>();
                        }
                        tmpHeaders.put(header.getName(), value);
                    }
                }
                storedContext.restore();

                if (tmpHeaders != null) {
                    for (Map.Entry<String, String> header : tmpHeaders.entrySet()) {
                        threadContext.putHeader(header.getKey(), header.getValue());
                    }
                    threadContext.putHeader(OPENSEARCH_SECURITY_REQUEST_HEADERS, String.join(",", tmpHeaders.keySet()));
                }
            });

            NettyAttribute.popFrom(request, Netty4HttpRequestHeaderVerifier.UNCONSUMED_PARAMS).ifPresent(unconsumedParams -> {
                for (String unconsumedParam : unconsumedParams) {
                    // Consume the parameter on the RestRequest
                    request.param(unconsumedParam);
                }
            });

            // Stash audit correlation ID: use X-Request-Id header if present, otherwise generate UUID
            if (threadContext.getTransient(ConfigConstants.SECURITY_AUDIT_REQUEST_ID) == null) {
                String requestId = sanitizeRequestId(threadContext.getHeader(Task.X_REQUEST_ID));
                threadContext.putTransient(ConfigConstants.SECURITY_AUDIT_REQUEST_ID, requestId);
            }

            RestRequest filteredRequest = maybeFilterRestRequest(request);

            final SecurityRequestChannel requestChannel = SecurityRequestFactory.from(request, channel);
            // for audit logging
            final SecurityRequestChannel filteredRequestChannel = SecurityRequestFactory.from(filteredRequest, channel);

            DlsRequestHeadersUtil.extractAndStoreDlsRequestHeaders(requestChannel, threadContext, settings);

            // Authenticate request
            if (!NettyAttribute.popFrom(request, Netty4HttpRequestHeaderVerifier.IS_AUTHENTICATED).orElse(false)) {
                // we aren't authenticated so we should skip this step
                checkAndAuthenticateRequest(requestChannel);
            }
            if (requestChannel.getQueuedResponse().isPresent()) {
                channel.sendResponse(requestChannel.getQueuedResponse().get().asRestResponse());
                return;
            }

            boolean performPermissionCheck = request.paramAsBoolean(SECURITY_PERFORM_PERMISSION_CHECK_PARAM, false);
            if (performPermissionCheck) {
                threadContext.putHeader(SECURITY_PERFORM_PERMISSION_CHECK_PARAM, Boolean.TRUE.toString());
            }
            // Authorize Request
            final User user = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
            String intiatingUser = threadContext.getTransient(OPENDISTRO_SECURITY_INITIATING_USER);
            if (userIsSuperAdmin(user, adminDNs)) {
                // Super admins are always authorized
                auditLog.logSucceededLogin(user.getName(), true, intiatingUser, filteredRequestChannel);
                if (performPermissionCheck) {
                    log.debug("Permission check skipped: Super admin has full access");
                    handleSuperAdminPermissionCheck(channel);
                    return;
                }
                delegate.handleRequest(request, maybeWrapForQueryCompletedAudit(request, channel, user), client);
                return;
            }
            if (user != null) {
                auditLog.logSucceededLogin(user.getName(), false, intiatingUser, filteredRequestChannel);
            }
            final Optional<SecurityResponse> deniedResponse = allowlistingSettings.checkRequestIsAllowed(requestChannel);

            if (deniedResponse.isPresent()) {
                channel.sendResponse(deniedResponse.get().asRestResponse());
                return;
            }

            authorizeRequest(delegate, filteredRequestChannel, user);
            if (filteredRequestChannel.getQueuedResponse().isPresent()) {
                channel.sendResponse(filteredRequestChannel.getQueuedResponse().get().asRestResponse());
                return;
            }

            // Caller was authorized, forward the request to the handler
            delegate.handleRequest(request, maybeWrapForQueryCompletedAudit(request, channel, user), client);
        }

        private void handleSuperAdminPermissionCheck(RestChannel channel) throws Exception {

            XContentBuilder builder = channel.newBuilder();
            builder.startObject();
            builder.field("accessAllowed", true);
            builder.field("missingPrivileges", Collections.emptyList());
            builder.endObject();

            channel.sendResponse(new BytesRestResponse(RestStatus.OK, builder));
        }

        RestRequest maybeFilterRestRequest(RestRequest request) throws IOException {
            // Skip PATCH because filtering only supports JSON object bodies, not arrays.
            if (delegate instanceof RestRequestFilter && (request.method() != RestRequest.Method.PATCH)) {
                return ((RestRequestFilter) delegate).getFilteredRequest(request);
            }
            return request;
        }

        // Other requests keep the original channel and skip the audit gate.
        private RestChannel maybeWrapForQueryCompletedAudit(RestRequest request, RestChannel channel, User user) {
            final String path = request.path();
            if (!QueryCompletedAuditTaskListener.isPplPath(path) || !(auditLog instanceof AuditLogImpl)) {
                return channel;
            }
            // Created before the gate, so a flag turned on mid-request cannot make _grammar or _explain look like a client run.
            RestAuditContext context = RestAuditContext.current(threadContext);
            if (context == null) {
                context = new RestAuditContext(path);
                threadContext.putTransient(RestAuditContext.TRANSIENT, context);
            }
            final String userName = user == null ? null : user.getName();
            if (!QueryCompletedAuditTaskListener.isPplQueryResponseRoute(path)
                || !((AuditLogImpl) auditLog).isQueryCompletedAuditEnabled(userName, true)) {
                return channel;
            }
            return AuditingRestChannel.wrap(channel, context);
        }
    }

    /**
     * This function wraps around all rest requests
     * If the request is authenticated, then it goes through a allowlisting check.
     * The allowlisting check works as follows:
     * If allowlisting is not enabled, then requests are handled normally.
     * If allowlisting is enabled, then SuperAdmin is allowed access to all APIs, regardless of what is currently allowlisted.
     * If allowlisting is enabled, then Non-SuperAdmin is allowed to access only those APIs that are allowlisted in {@link #requests}
     * For example: if allowlisting is enabled and requests = ["/_cat/nodes"], then SuperAdmin can access all APIs, but non SuperAdmin
     * can only access "/_cat/nodes"
     * Further note: Some APIs are only accessible by SuperAdmin, regardless of allowlisting. For example: /_opendistro/_security/api/allowlist is only accessible by SuperAdmin.
     * See {@link AllowlistApiAction} for the implementation of this API.
     * SuperAdmin is identified by credentials, which can be passed in the curl request.
     */
    public RestHandler wrap(RestHandler original, AdminDNs adminDNs, Set<RestHeaderDefinition> headersToCopy) {
        return new AuthczRestHandler(original, adminDNs, headersToCopy);
    }

    /**
     * Checks if a given user is a SuperAdmin
     */
    boolean userIsSuperAdmin(User user, AdminDNs adminDNs) {
        return user != null && adminDNs.isAdmin(user);
    }

    /**
     * Authorizes REST routes without replacing authorization of the transport actions they execute.
     *
     * <p>An {@code ADMINISTRATIVE} route requires at least one mapped security role listed in
     * {@code plugins.security.restapi.roles_enabled}. This is an additional gate, not a grant of action permissions:
     * any {@link NamedRoute} permissions are checked below, and the handler's transport actions still pass through
     * {@link SecurityFilter}. For example, Job Scheduler's list-jobs API also requires the cluster permission
     * {@code cluster:admin/opensearch/jobscheduler/jobs/all}. The enabled role and action permission may come from
     * different roles. Raw backend-role names do not satisfy this gate unless mapped to an enabled security role.
     *
     * <p>Unlike the Security management APIs, marking a plugin route administrative does not make membership in
     * an enabled role sufficient to execute its operations. This check neither elevates the caller nor changes
     * their thread context. Security-specific endpoint restrictions and granular {@code restapi:admin/...}
     * permissions do not apply here. Admin-certificate requests bypass this method in the calling handler.
     * Unmarked routes retain their existing authorization behavior.
     *
     * @param original REST handler originating request
     * @param request security representation of request metadata
     * @param user authenticated user
     */
    void authorizeRequest(RestHandler original, SecurityRequestChannel request, User user) {
        List<RestHandler.Route> restRoutes = original.routes();
        Optional<RestHandler.Route> handler = restRoutes.stream()
            .filter(rh -> rh.getMethod().equals(request.method()))
            .filter(rh -> restPathMatches(request.path(), rh.getPath()))
            .findFirst();
        // Administrative metadata adds a role gate; it does not replace route or transport action permissions.
        if (handler.isPresent()
            && handler.get().hasProperty(RestHandler.Route.Property.ADMINISTRATIVE)
            && !evaluator.isRestAdmin(user, restAdminRoles)) {
            auditLog.logMissingPrivileges(request.path(), user == null ? null : user.getName(), request);
            request.queueForSending(
                new SecurityResponse(
                    HttpStatus.SC_FORBIDDEN,
                    "Administrative routes require a role listed in " + ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED
                )
            );
            return;
        }
        final boolean routeSupportsRestAuthorization = handler.isPresent() && handler.get() instanceof NamedRoute;
        if (routeSupportsRestAuthorization) {
            PrivilegesEvaluatorResponse pres;
            NamedRoute route = ((NamedRoute) handler.get());
            // Check both route.actionNames() and route.name(). The presence of either is sufficient.
            Set<String> actionNames = ImmutableSet.<String>builder()
                .addAll(route.actionNames() != null ? route.actionNames() : Collections.emptySet())
                .add(route.name())
                .build();
            pres = evaluator.evaluate(user, route.name(), actionNames);

            if (log.isDebugEnabled()) {
                log.debug(pres.toString());
            }
            if (pres.isAllowed()) {
                log.debug("Request has been granted");
                auditLog.logGrantedPrivileges(user.getName(), request);
            } else {
                auditLog.logMissingPrivileges(route.name(), user.getName(), request);
                String err = String.format("no permissions for %s and %s", pres.getMissingPrivileges(), user);
                log.debug(err);

                request.queueForSending(new SecurityResponse(HttpStatus.SC_FORBIDDEN, err));
            }
        }
    }

    public void checkAndAuthenticateRequest(SecurityRequestChannel requestChannel) throws Exception {
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN, Origin.REST.toString());

        if (HTTPHelper.containsBadHeader(requestChannel)) {
            final OpenSearchException exception = ExceptionUtils.createBadHeaderException();
            log.error(exception.toString());
            auditLog.logBadHeaders(requestChannel);

            requestChannel.queueForSending(new SecurityResponse(HttpStatus.SC_FORBIDDEN, exception));
            return;
        }

        if (SSLRequestHelper.containsBadHeader(threadContext, ConfigConstants.OPENDISTRO_SECURITY_CONFIG_PREFIX)) {
            final OpenSearchException exception = ExceptionUtils.createBadHeaderException();
            log.error(exception.toString());
            auditLog.logBadHeaders(requestChannel);

            requestChannel.queueForSending(new SecurityResponse(HttpStatus.SC_FORBIDDEN, exception));
            return;
        }

        final SSLInfo sslInfo;
        try {
            if ((sslInfo = SSLRequestHelper.getSSLInfo(settings, configPath, requestChannel, principalExtractor)) != null) {
                if (sslInfo.getPrincipal() != null) {
                    threadContext.putTransient("_opendistro_security_ssl_principal", sslInfo.getPrincipal());
                }

                if (sslInfo.getX509Certs() != null) {
                    threadContext.putTransient("_opendistro_security_ssl_peer_certificates", sslInfo.getX509Certs());
                }
                threadContext.putTransient("_opendistro_security_ssl_protocol", sslInfo.getProtocol());
                threadContext.putTransient("_opendistro_security_ssl_cipher", sslInfo.getCipher());
            }
        } catch (SSLPeerUnverifiedException e) {
            log.error("No ssl info", e);
            auditLog.logSSLException(requestChannel, e);
            requestChannel.queueForSending(new SecurityResponse(HttpStatus.SC_FORBIDDEN, e));
            return;
        }

        if (!compatConfig.restAuthEnabled()) {
            // Authentication is disabled
            return;
        }

        // A SuperAdmin certificate is always recognized, including on endpoints that skip authentication (whoami, health)
        if (!SecurityRestUtils.shouldSkipAuthentication(requestChannel) || registry.hasSuperAdminCertificate()) {
            if (!registry.authenticate(requestChannel)) {
                // another roundtrip
                org.apache.logging.log4j.ThreadContext.remove("user");
            } else {
                // make it possible to filter logs by username
                org.apache.logging.log4j.ThreadContext.put(
                    "user",
                    ((User) threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER)).getName()
                );
            }
        }
    }

    @Subscribe
    public void onAllowlistingSettingChanged(AllowlistingSettings allowlistingSettings) {
        this.allowlistingSettings = allowlistingSettings;
    }

    /**
     * Determines if the request's path is a match for the configured handler path.
     *
     * @param requestPath The path from the {@link NamedRoute}
     * @param handlerPath The path from the {@link RestHandler.Route}
     * @return true if the request path matches the route
     */
    private boolean restPathMatches(String requestPath, String handlerPath) {
        // Trim leading and trailing slashes
        requestPath = requestPath.replaceAll("^/+", "").replaceAll("/+$", "");
        handlerPath = handlerPath.replaceAll("^/+", "").replaceAll("/+$", "");
        // Check exact match
        if (handlerPath.equals(requestPath)) {
            return true;
        }
        // Split path to evaluate named params
        String[] handlerSplit = handlerPath.split("/");
        String[] requestSplit = requestPath.split("/");
        if (handlerSplit.length != requestSplit.length) {
            return false;
        }
        for (int i = 0; i < handlerSplit.length; i++) {
            if (!(handlerSplit[i].equals(requestSplit[i]) || (handlerSplit[i].startsWith("{") && handlerSplit[i].endsWith("}")))) {
                return false;
            }
        }
        return true;
    }

    /** Pre-compiled pattern for control character stripping — avoids recompilation on every call. */
    private static final Pattern CONTROL_CHARS = Pattern.compile("\\p{Cntrl}");

    /**
     * Sanitizes a raw X-Request-Id header value for use as an audit correlation ID.
     * Strips control characters to prevent log injection. Does not truncate — core's
     * http.request_id.max_length setting already validates length before the header reaches us.
     * Returns null if the input reduces to empty after sanitization (caller should skip storing).
     */
    public static String sanitizeRequestId(String rawRequestId) {
        if (rawRequestId == null || rawRequestId.isEmpty()) {
            return UUIDs.base64UUID();
        }
        rawRequestId = CONTROL_CHARS.matcher(rawRequestId).replaceAll("");
        if (rawRequestId.isEmpty()) {
            // Header was entirely control chars — unusable. Return null so each node
            // doesn't independently generate a different ID (which defeats correlation).
            return null;
        }
        return rawRequestId;
    }
}
