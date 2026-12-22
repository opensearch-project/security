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

package org.opensearch.security.auditlog.impl;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

import org.opensearch.SpecialPermission;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.env.Environment;
import org.opensearch.index.engine.Engine.Delete;
import org.opensearch.index.engine.Engine.DeleteResult;
import org.opensearch.index.engine.Engine.Index;
import org.opensearch.index.engine.Engine.IndexResult;
import org.opensearch.index.get.GetResult;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.config.AuditConfig;
import org.opensearch.security.auditlog.routing.AuditMessageRouter;
import org.opensearch.security.filter.SecurityRequest;
import org.opensearch.security.filter.SecurityRestFilter;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.UserFactory;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportRequest;
import org.opensearch.transport.client.Client;

import org.greenrobot.eventbus.Subscribe;

public class AuditLogImpl extends AbstractAuditLog {

    private final AuditMessageRouter messageRouter;
    private final Settings settings;
    private final boolean messageRouterEnabled;
    private volatile boolean enabled;
    private final Thread shutdownHook;

    /**
     * Only used for testing.
     */
    public AuditLogImpl(
        final Settings settings,
        final Path configPath,
        final Client clientProvider,
        final ThreadPool threadPool,
        final IndexNameExpressionResolver resolver,
        final ClusterService clusterService
    ) {
        this(settings, configPath, clientProvider, threadPool, resolver, clusterService, null, new UserFactory.Simple());
    }

    public AuditLogImpl(
        final Settings settings,
        final Path configPath,
        final Client clientProvider,
        final ThreadPool threadPool,
        final IndexNameExpressionResolver resolver,
        final ClusterService clusterService,
        final Environment environment,
        final UserFactory userFactory
    ) {
        super(settings, threadPool, resolver, clusterService, environment, userFactory);
        this.settings = settings;
        this.messageRouter = new AuditMessageRouter(settings, clientProvider, threadPool, configPath, clusterService);
        this.messageRouterEnabled = this.messageRouter.isEnabled();

        log.info("Message routing enabled: {}", this.messageRouterEnabled);

        SpecialPermission.check();
        shutdownHook = AccessController.doPrivileged(this::addShutdownHook);
        log.debug("Shutdown hook {} registered", shutdownHook);
    }

    @Subscribe
    public void setConfig(final AuditConfig auditConfig) {
        enabled = auditConfig.isEnabled() && messageRouterEnabled;
        onAuditConfigFilterChanged(auditConfig.getFilter());
        onComplianceConfigChanged(auditConfig.getCompliance());
    }

    /**
     * Dynamically toggle audit logging on/off via cluster setting.
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    @Override
    protected void enableRoutes() {
        if (messageRouterEnabled) {
            messageRouter.enableRoutes(settings);
        }
    }

    private Thread addShutdownHook() {
        Thread shutdownHook = new Thread(() -> messageRouter.close());
        Runtime.getRuntime().addShutdownHook(shutdownHook);
        return shutdownHook;
    }

    private Boolean removeShutdownHook() {
        return Runtime.getRuntime().removeShutdownHook(shutdownHook);
    }

    @Override
    public void close() throws IOException {

        log.info("Closing {}", getClass().getSimpleName());

        try {
            final boolean removed = AccessController.doPrivileged(this::removeShutdownHook);
            if (removed) {
                log.debug("Shutdown hook {} unregistered", shutdownHook);
                shutdownHook.run();
            } else {
                log.warn("Shutdown hook {} is not registered", shutdownHook);
            }
        } catch (IllegalStateException e) {
            log.debug("Fail to unregister shutdown hook {}. Shutdown is in progress.", shutdownHook, e);
        }
    }

    @Override
    protected void save(final AuditMessage msg) {
        if (enabled) {
            // Try transient first (coordinating node, already sanitized by SecurityRestFilter),
            // fall back to X-Request-Id header (propagated by core to remote nodes — needs sanitization)
            String requestId = getThreadContext().getTransient(ConfigConstants.SECURITY_AUDIT_REQUEST_ID);
            if (requestId == null) {
                String rawHeader = getThreadContext().getHeader(Task.X_REQUEST_ID);
                if (rawHeader != null && !rawHeader.isEmpty()) {
                    requestId = SecurityRestFilter.sanitizeRequestId(rawHeader);
                }
            }
            msg.addRequestId(requestId);
            messageRouter.route(msg);
        }
    }

    /** Whether a {@link AuditCategory#QUERY_COMPLETED} record should be recorded for the given user and origin. */
    public boolean isQueryCompletedAuditEnabled(String user, Origin origin) {
        return isQueryCompletedAuditEnabled(user, origin, null, null);
    }

    /** As above, additionally skipping requests excluded by {@code ignore_requests}. */
    public boolean isQueryCompletedAuditEnabled(String user, Origin origin, String restPath, String action) {
        AuditConfig.Filter filter = getFilter();
        if (!enabled
            || filter == null
            || !filter.isQueryCompletedEnabled()
            || filter.getDisabledCategories().contains(AuditCategory.QUERY_COMPLETED)
            || !filter.isAuditEnabled(user)) {
            return false;
        }
        // ignore_requests matches a REST path or a transport action name through the same matcher.
        if ((restPath != null && filter.isRequestAuditDisabled(restPath)) || (action != null && filter.isRequestAuditDisabled(action))) {
            return false;
        }
        boolean restEnabled = filter.isRestApiAuditEnabled() && !filter.getDisabledRestCategories().contains(AuditCategory.QUERY_COMPLETED);
        boolean transportEnabled = filter.isTransportApiAuditEnabled()
            && !filter.getDisabledTransportCategories().contains(AuditCategory.QUERY_COMPLETED);
        if (origin == Origin.TRANSPORT || origin == Origin.GRPC) {
            return transportEnabled;
        }
        // A PPL query arrives over REST; treat an unknown origin as REST too.
        return restEnabled;
    }

    public void logQueryCompleted(AuditMessage message) {
        if (enabled) {
            save(message);
        }
    }

    @Override
    public void logFailedLogin(String effectiveUser, boolean securityAdmin, String initiatingUser, SecurityRequest request) {
        if (enabled) {
            super.logFailedLogin(effectiveUser, securityAdmin, initiatingUser, request);
        }
    }

    @Override
    public void logFailedLogin(
        String effectiveUser,
        boolean securityAdmin,
        String initiatingUser,
        SecurityRequest request,
        String attemptedUser,
        String failureReason
    ) {
        if (enabled) {
            super.logFailedLogin(effectiveUser, securityAdmin, initiatingUser, request, attemptedUser, failureReason);
        }
    }

    @Override
    public void logSucceededLogin(String effectiveUser, boolean securityAdmin, String initiatingUser, SecurityRequest request) {
        if (enabled) {
            super.logSucceededLogin(effectiveUser, securityAdmin, initiatingUser, request);
        }
    }

    @Override
    public void logMissingPrivileges(String privilege, String effectiveUser, SecurityRequest request) {
        if (enabled) {
            super.logMissingPrivileges(privilege, effectiveUser, request);
        }
    }

    @Override
    public void logGrantedPrivileges(String effectiveUser, SecurityRequest request) {
        if (enabled) {
            super.logGrantedPrivileges(effectiveUser, request);
        }
    }

    @Override
    public void logMissingPrivileges(String privilege, TransportRequest request, Task task) {
        if (enabled) {
            super.logMissingPrivileges(privilege, request, task);
        }
    }

    @Override
    public void logGrantedPrivileges(String privilege, TransportRequest request, Task task) {
        if (enabled) {
            super.logGrantedPrivileges(privilege, request, task);
        }
    }

    @Override
    public void logIndexEvent(String privilege, TransportRequest request, Task task) {
        if (enabled) {
            super.logIndexEvent(privilege, request, task);
        }
    }

    @Override
    public void logSettingsChange(String action, TransportRequest request, Task task) {
        if (enabled) {
            super.logSettingsChange(action, request, task);
        }
    }

    @Override
    public void logBadHeaders(TransportRequest request, String action, Task task) {
        if (enabled) {
            super.logBadHeaders(request, action, task);
        }
    }

    @Override
    public void logBadHeaders(SecurityRequest request) {
        if (enabled) {
            super.logBadHeaders(request);
        }
    }

    @Override
    public void logSecurityIndexAttempt(TransportRequest request, String action, Task task) {
        if (enabled) {
            super.logSecurityIndexAttempt(request, action, task);
        }
    }

    @Override
    public void logSSLException(TransportRequest request, Throwable t, String action, Task task) {
        if (enabled) {
            super.logSSLException(request, t, action, task);
        }
    }

    @Override
    public void logSSLException(SecurityRequest request, Throwable t) {
        if (enabled) {
            super.logSSLException(request, t);
        }
    }

    @Override
    public void logDocumentRead(String index, String id, ShardId shardId, Map<String, String> fieldNameValues) {
        if (enabled) {
            super.logDocumentRead(index, id, shardId, fieldNameValues);
        }
    }

    @Override
    public void logDocumentWritten(ShardId shardId, GetResult originalResult, Index currentIndex, IndexResult result) {
        if (enabled) {
            super.logDocumentWritten(shardId, originalResult, currentIndex, result);
        }
    }

    @Override
    public void logDocumentDeleted(ShardId shardId, Delete delete, DeleteResult result, GetResult originalResult) {
        if (enabled) {
            super.logDocumentDeleted(shardId, delete, result, originalResult);
        }
    }

    @Override
    public void logApiTokenCreated(String tokenName, String createdBy) {
        if (enabled) {
            super.logApiTokenCreated(tokenName, createdBy);
        }
    }

    @Override
    public void logApiTokenRevoked(String tokenId, String revokedBy) {
        if (enabled) {
            super.logApiTokenRevoked(tokenId, revokedBy);
        }
    }

    @Override
    public void logResourceAccessGranted(
        String action,
        String resourceId,
        String resourceType,
        String resourceIndex,
        TransportRequest request,
        Task task
    ) {
        if (enabled) {
            super.logResourceAccessGranted(action, resourceId, resourceType, resourceIndex, request, task);
        }
    }

    @Override
    public void logResourceAccessDenied(
        String action,
        String resourceId,
        String resourceType,
        String resourceIndex,
        TransportRequest request,
        Task task
    ) {
        if (enabled) {
            super.logResourceAccessDenied(action, resourceId, resourceType, resourceIndex, request, task);
        }
    }

    @Override
    public void logResourceSharingChanged(
        String resourceId,
        String resourceType,
        String sharingAction,
        String sharingResult,
        String recipientsAdded,
        String recipientsRevoked,
        String shareWith,
        TransportRequest request,
        Task task
    ) {
        if (enabled) {
            super.logResourceSharingChanged(
                resourceId,
                resourceType,
                sharingAction,
                sharingResult,
                recipientsAdded,
                recipientsRevoked,
                shareWith,
                request,
                task
            );
        }
    }

    @Override
    protected void logExternalConfig() {
        if (enabled) {
            super.logExternalConfig();
        }
    }

}
