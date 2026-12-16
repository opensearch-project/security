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
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.IntSummaryStatistics;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

import com.google.common.annotations.VisibleForTesting;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.hc.core5.net.URIBuilder;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.collect.Tuple;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.common.xcontent.json.JsonXContent;
import org.opensearch.core.common.Strings;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.common.transport.TransportAddress;
import org.opensearch.core.common.util.CollectionUtils;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.xcontent.MediaType;
import org.opensearch.rest.RestRequest;
import org.opensearch.security.auditlog.AuditLog.Operation;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.auditlog.config.AuditConfig;
import org.opensearch.security.dlic.rest.support.Utils;
import org.opensearch.security.filter.OpenSearchRequest;
import org.opensearch.security.filter.SecurityRequest;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.support.WildcardMatcher;

import org.joda.time.DateTime;
import org.joda.time.DateTimeZone;
import org.joda.time.format.DateTimeFormat;
import org.joda.time.format.DateTimeFormatter;

import static org.opensearch.security.OpenSearchSecurityPlugin.LEGACY_OPENDISTRO_PREFIX;
import static org.opensearch.security.OpenSearchSecurityPlugin.PLUGINS_PREFIX;

public final class AuditMessage {

    private static final Logger log = LogManager.getLogger(AuditMessage.class);

    // clustername and cluster uuid
    private static final WildcardMatcher AUTHORIZATION_HEADER = WildcardMatcher.from("Authorization").ignoreCase();
    private static final String SENSITIVE_KEY = "password";
    private static final String SENSITIVE_REPLACEMENT_VALUE = "__SENSITIVE__";

    private static final Pattern SENSITIVE_PATHS = Pattern.compile(
        "/(" + LEGACY_OPENDISTRO_PREFIX + "|" + PLUGINS_PREFIX + ")/api/(account.*|internalusers.*|user.*)"
    );

    @VisibleForTesting
    public static final String BCRYPT_REGEX = "\\$2[ayb]\\$.{56}";
    public static final String PBKDF2_REGEX = "\\$\\d+\\$\\d+\\$[A-Za-z0-9+/]+={0,2}\\$[A-Za-z0-9+/]+={0,2}";
    public static final String ARGON2_REGEX =
        "\\$argon2(?:id|i|d)\\$v=\\d+\\$(?:[a-z]=\\d+,?)+\\$[A-Za-z0-9+/]+={0,2}\\$[A-Za-z0-9+/]+={0,2}";
    public static final Pattern HASH_REGEX_PATTERN = Pattern.compile(BCRYPT_REGEX + "|" + PBKDF2_REGEX + "|" + ARGON2_REGEX);
    private static final String HASH_REPLACEMENT_VALUE = "__HASH__";
    private static final String INTERNALUSERS_DOC_ID = CType.INTERNALUSERS.toLCString();

    public static final String FORMAT_VERSION = "audit_format_version";
    public static final String CATEGORY = "audit_category";
    public static final String REQUEST_EFFECTIVE_USER = "audit_request_effective_user";
    public static final String REQUEST_INITIATING_USER = "audit_request_initiating_user";
    public static final String REQUEST_TENANT = "audit_request_tenant";
    public static final String UTC_TIMESTAMP = "@timestamp";

    public static final String CLUSTER_NAME = "audit_cluster_name";
    public static final String NODE_ID = "audit_node_id";
    public static final String NODE_HOST_ADDRESS = "audit_node_host_address";
    public static final String NODE_HOST_NAME = "audit_node_host_name";
    public static final String NODE_NAME = "audit_node_name";

    public static final String ORIGIN = "audit_request_origin";
    public static final String REMOTE_ADDRESS = "audit_request_remote_address";

    public static final String REST_REQUEST_PATH = "audit_rest_request_path";
    public static final String REST_REQUEST_PARAMS = "audit_rest_request_params";
    public static final String REST_REQUEST_HEADERS = "audit_rest_request_headers";
    public static final String REST_REQUEST_METHOD = "audit_rest_request_method";

    public static final String TRANSPORT_REQUEST_TYPE = "audit_transport_request_type";
    public static final String TRANSPORT_ACTION = "audit_transport_action";
    public static final String TRANSPORT_REQUEST_HEADERS = "audit_transport_headers";

    public static final String ID = "audit_trace_doc_id";
    // public static final String TYPES = "audit_trace_doc_types";
    // public static final String SOURCE = "audit_trace_doc_source";
    public static final String INDICES = "audit_trace_indices";
    public static final String SHARD_ID = "audit_trace_shard_id";
    public static final String RESOLVED_INDICES = "audit_trace_resolved_indices";

    public static final String EXCEPTION = "audit_request_exception_stacktrace";
    public static final String IS_ADMIN_DN = "audit_request_effective_user_is_admin";
    public static final String PRIVILEGE = "audit_request_privilege";

    public static final String TASK_ID = "audit_trace_task_id";
    public static final String TASK_PARENT_ID = "audit_trace_task_parent_id";

    public static final String REQUEST_BODY = "audit_request_body";
    public static final String COMPLIANCE_DIFF_IS_NOOP = "audit_compliance_diff_is_noop";
    public static final String COMPLIANCE_DIFF_CONTENT = "audit_compliance_diff_content";
    public static final String COMPLIANCE_FILE_INFOS = "audit_compliance_file_infos";

    // public static final String COMPLIANCE_DIFF_STORED_IS_NOOP = "audit_compliance_diff_stored_is_noop";
    // public static final String COMPLIANCE_STORED_FIELDS_CONTENT = "audit_compliance_stored_fields_content";

    public static final String REQUEST_LAYER = "audit_request_layer";

    // QUERY_COMPLETED completion-record fields: the one record written per PPL query.
    public static final String REST_RESPONSE_STATUS = "audit_rest_response_status";
    public static final String REQUEST_RESULT = "audit_request_result";
    public static final String REQUEST_DURATION_MILLIS = "audit_request_duration_millis";
    public static final String REQUEST_FAILURE_DETAILS = "audit_request_failure_details";
    public static final String QUERY_WLM = "audit_wlm";

    public static final String COMPLIANCE_OPERATION = "audit_compliance_operation";
    public static final String COMPLIANCE_DOC_VERSION = "audit_compliance_doc_version";

    public static final String SETTINGS_CHANGES = "audit_settings_changes";

    public static final String SPLIT_MESSAGE_IDENTIFIER = "audit_split_message_id";

    // Resource Sharing audit fields
    public static final String RESOURCE_ID = "audit_resource_id";
    public static final String RESOURCE_TYPE = "audit_resource_type";
    public static final String RESOURCE_INDEX = "audit_resource_index";
    public static final String RESOURCE_ACCESS_RESULT = "audit_resource_access_result";
    public static final String RESOURCE_SHARING_ACTION = "audit_resource_sharing_action";
    public static final String RESOURCE_SHARING_RESULT = "audit_resource_sharing_result";
    public static final String RESOURCE_RECIPIENTS_ADDED = "audit_resource_recipients_added";
    public static final String RESOURCE_RECIPIENTS_REVOKED = "audit_resource_recipients_revoked";
    public static final String RESOURCE_SHARE_WITH = "audit_resource_share_with";

    public static final String REQUEST_ID = "audit_request_id";

    // Audit field enrichment — high-value fields for investigability
    public static final String USER_AGENT = "audit_request_user_agent";
    public static final String USER_ROLES = "audit_request_user_roles";
    public static final String AUTH_METHOD = "audit_request_auth_method";

    /**
     * Principal presented by a rejected credential on a {@link AuditCategory#FAILED_LOGIN}
     * event. Distinct from {@link #REQUEST_EFFECTIVE_USER}, which is only populated when
     * an identity has been established. Values are truncated to
     * {@link #MAX_ATTEMPTED_USER_LENGTH} characters because attempted principals are
     * untrusted input.
     */
    public static final String REQUEST_ATTEMPTED_USER = "audit_request_attempted_user";

    /**
     * Structured reason a credential was rejected (see
     * {@link org.opensearch.security.auth.AuthenticationFailureReason}). Populated on
     * {@link AuditCategory#FAILED_LOGIN} events alongside {@link #REQUEST_ATTEMPTED_USER}
     * so investigators can distinguish rejection modes without parsing free-form log
     * messages.
     */
    public static final String AUTHENTICATION_FAILURE_REASON = "audit_authentication_failure_reason";

    /**
     * Maximum length of the {@link #REQUEST_ATTEMPTED_USER} field. Untrusted input is
     * truncated to protect downstream consumers of the audit log.
     */
    static final int MAX_ATTEMPTED_USER_LENGTH = 256;

    private static final String TRUNCATION_MARKER = "...";

    private static final DateTimeFormatter DEFAULT_FORMAT = DateTimeFormat.forPattern("yyyy-MM-dd'T'HH:mm:ss.SSSZZ");
    private final Map<String, Object> auditInfo = new HashMap<String, Object>(50);
    private final AuditCategory msgCategory;

    public AuditMessage(final AuditCategory msgCategory, final ClusterService clusterService, final Origin origin, final Origin layer) {
        this.msgCategory = Objects.requireNonNull(msgCategory);
        final String currentTime = currentTime();
        auditInfo.put(FORMAT_VERSION, 4);
        auditInfo.put(CATEGORY, Objects.requireNonNull(msgCategory));
        auditInfo.put(UTC_TIMESTAMP, currentTime);
        auditInfo.put(NODE_HOST_ADDRESS, Objects.requireNonNull(clusterService).localNode().getHostAddress());
        auditInfo.put(NODE_ID, Objects.requireNonNull(clusterService).localNode().getId());
        auditInfo.put(NODE_HOST_NAME, Objects.requireNonNull(clusterService).localNode().getHostName());
        auditInfo.put(NODE_NAME, Objects.requireNonNull(clusterService).localNode().getName());
        auditInfo.put(CLUSTER_NAME, Objects.requireNonNull(clusterService).getClusterName().value());

        if (origin != null) {
            auditInfo.put(ORIGIN, origin);
        }

        if (layer != null) {
            auditInfo.put(REQUEST_LAYER, layer);
        }
    }

    public void addRemoteAddress(TransportAddress remoteAddress) {
        if (remoteAddress != null && remoteAddress.getAddress() != null) {
            auditInfo.put(REMOTE_ADDRESS, remoteAddress.getAddress());
        }
    }

    public void addRequestId(String requestId) {
        if (requestId != null && !requestId.isEmpty()) {
            auditInfo.put(REQUEST_ID, requestId);
        }
    }

    public void addIsAdminDn(boolean isAdminDn) {
        auditInfo.put(IS_ADMIN_DN, isAdminDn);
    }

    public void addException(Throwable t) {
        if (t != null) {
            auditInfo.put(EXCEPTION, ExceptionsHelper.stackTrace(t));
        }
    }

    public void addPrivilege(String priv) {
        if (priv != null) {
            auditInfo.put(PRIVILEGE, priv);
        }
    }

    public void addInitiatingUser(String user) {
        if (user != null) {
            auditInfo.put(REQUEST_INITIATING_USER, user);
        }
    }

    public void addEffectiveUser(String user) {
        if (user != null) {
            auditInfo.put(REQUEST_EFFECTIVE_USER, user);
        }
    }

    /**
     * Record the principal presented by a rejected credential. Values are truncated to
     * {@link #MAX_ATTEMPTED_USER_LENGTH} characters because attempted principals are
     * untrusted input.
     *
     * @param attemptedUser attempted principal, or {@code null} for no-op
     */
    public void addAttemptedUser(String attemptedUser) {
        if (attemptedUser != null && !attemptedUser.isEmpty()) {
            auditInfo.put(REQUEST_ATTEMPTED_USER, truncate(attemptedUser, MAX_ATTEMPTED_USER_LENGTH));
        }
    }

    /**
     * Record the structured reason authentication failed.
     *
     * @param failureReason reason enum name, or {@code null} for no-op
     */
    public void addAuthenticationFailureReason(String failureReason) {
        if (failureReason != null && !failureReason.isEmpty()) {
            auditInfo.put(AUTHENTICATION_FAILURE_REASON, failureReason);
        }
    }

    private static String truncate(final String value, final int maxLength) {
        if (value.length() <= maxLength) {
            return value;
        }
        int end = maxLength - TRUNCATION_MARKER.length();
        // Don't split a surrogate pair
        if (Character.isHighSurrogate(value.charAt(end - 1))) {
            end--;
        }
        return value.substring(0, end) + TRUNCATION_MARKER;
    }

    public void addTenant(String tenant) {
        if (tenant != null && !tenant.isEmpty()) {
            auditInfo.put(REQUEST_TENANT, tenant);
        }
    }

    public void addPath(String path) {
        if (path != null) {
            auditInfo.put(REST_REQUEST_PATH, path);
        }
    }

    public void addComplianceWriteDiffSource(String diff) {
        if (diff != null && !diff.isEmpty()) {
            auditInfo.put(COMPLIANCE_DIFF_CONTENT, diff);
            auditInfo.put(COMPLIANCE_DIFF_IS_NOOP, false);
        } else if (diff != null && diff.isEmpty()) {
            auditInfo.put(COMPLIANCE_DIFF_IS_NOOP, true);
        }
    }

    void addSecurityConfigWriteDiffSource(final String diff, final String id) {
        addComplianceWriteDiffSource(redactSecurityConfigContent(diff, id));
    }

    // public void addComplianceWriteStoredFields0(String diff) {
    // if (diff != null && !diff.isEmpty()) {
    // auditInfo.put(COMPLIANCE_STORED_FIELDS_CONTENT, diff);
    // //auditInfo.put(COMPLIANCE_DIFF_STORED_IS_NOOP, false);
    // }
    // }

    public void addTupleToRequestBody(Tuple<MediaType, BytesReference> xContentTuple) {
        if (xContentTuple != null) {
            try {
                auditInfo.put(REQUEST_BODY, XContentHelper.convertToJson(xContentTuple.v2(), false, xContentTuple.v1()));
            } catch (Exception e) {
                auditInfo.put(REQUEST_BODY, "ERROR: Unable to convert to json because of " + e.toString());
            }
        }
    }

    public void addMapToRequestBody(Map<String, ?> map) {
        if (map != null) {
            auditInfo.put(REQUEST_BODY, Utils.convertStructuredMapToJson(map));
        }
    }

    public void addUnescapedJsonToRequestBody(String source) {
        if (source != null) {
            auditInfo.put(REQUEST_BODY, source);
        }
    }

    private String redactSecurityConfigContent(String content, String id) {
        if (content != null && INTERNALUSERS_DOC_ID.equals(id)) {
            content = HASH_REGEX_PATTERN.matcher(content).replaceAll(HASH_REPLACEMENT_VALUE);
        }
        return content;
    }

    void addSecurityConfigContentToRequestBody(final String source, final String id) {
        if (source != null) {
            final String redactedContent = redactSecurityConfigContent(source, id);
            auditInfo.put(REQUEST_BODY, redactedContent);
        }
    }

    void addSecurityConfigTupleToRequestBody(final Tuple<XContentType, BytesReference> xContentTuple, final String id) {
        if (xContentTuple != null) {
            try {
                addSecurityConfigContentToRequestBody(XContentHelper.convertToJson(xContentTuple.v2(), false, xContentTuple.v1()), id);
            } catch (Exception e) {
                auditInfo.put(REQUEST_BODY, "ERROR: Unable to convert to json");
            }
        }
    }

    void addSecurityConfigMapToRequestBody(final Map<String, ?> map, final String id) {
        if (map != null) {
            addSecurityConfigContentToRequestBody(Utils.convertStructuredMapToJson(map), id);
        }
    }

    public void addRequestType(String requestType) {
        if (requestType != null) {
            auditInfo.put(TRANSPORT_REQUEST_TYPE, requestType);
        }
    }

    public void addAction(String action) {
        if (action != null) {
            auditInfo.put(TRANSPORT_ACTION, action);
        }
    }

    public void addId(String id) {
        if (id != null) {
            auditInfo.put(ID, id);
        }
    }

    /*public void addTypes(String[] types) {
        if (types != null && types.length > 0) {
            auditInfo.put(TYPES, types);
        }
    }

    public void addType(String type) {
        if (type != null) {
            auditInfo.put(TYPES, new String[] { type });
        }
    }*/

    public void addFileInfos(Map<String, Path> paths) {
        if (paths != null && !paths.isEmpty()) {
            List<Object> infos = new ArrayList<>();
            for (Entry<String, Path> path : paths.entrySet()) {

                try {
                    if (Files.isReadable(path.getValue())) {
                        final String chcksm = DigestUtils.sha256Hex(Files.readAllBytes(path.getValue()));
                        FileTime lm = Files.getLastModifiedTime(path.getValue(), LinkOption.NOFOLLOW_LINKS);
                        Map<String, Object> innerInfos = new HashMap<>();
                        innerInfos.put("sha256", chcksm);
                        innerInfos.put("last_modified", formatTime(lm.toMillis()));
                        innerInfos.put("key", path.getKey());
                        innerInfos.put("path", path.getValue().toAbsolutePath().toString());
                        infos.add(innerInfos);
                    }
                } catch (Throwable e) {
                    // ignore non readable files
                }
            }
            auditInfo.put(COMPLIANCE_FILE_INFOS, infos);
        }
    }

    /*public void addSource(Map<String, String> source) {
        if (source != null && !source.isEmpty()) {
            auditInfo.put(REQUEST_BODY, source);
        }
    }*/

    public void addIndices(String[] indices) {
        if (indices != null && indices.length > 0) {
            auditInfo.put(INDICES, indices);
        }

    }

    public void addResolvedIndices(String[] resolvedIndices) {
        if (resolvedIndices != null && resolvedIndices.length > 0) {
            auditInfo.put(RESOLVED_INDICES, resolvedIndices);
        }
    }

    public void addTaskId(long id) {
        auditInfo.put(TASK_ID, auditInfo.get(NODE_ID) + ":" + id);
    }

    public void addShardId(ShardId id) {
        if (id != null) {
            auditInfo.put(SHARD_ID, id.getId());
        }
    }

    public void addTaskParentId(String id) {
        if (id != null) {
            auditInfo.put(TASK_PARENT_ID, id);
        }
    }

    public void addRestParams(Map<String, String> params, AuditConfig.Filter filter) {
        if (params != null && !params.isEmpty()) {
            Map<String, String> redactedParams = new HashMap<>();
            for (Entry<String, String> param : params.entrySet()) {
                if (filter != null && filter.shouldExcludeUrlParam(param.getKey())) {
                    redactedParams.put(param.getKey(), "REDACTED");
                } else {
                    redactedParams.put(param.getKey(), param.getValue());
                }
            }
            auditInfo.put(REST_REQUEST_PARAMS, redactedParams);
        }
    }

    public void addRestHeaders(Map<String, List<String>> headers, boolean excludeSensitiveHeaders, AuditConfig.Filter filter) {
        if (headers != null && !headers.isEmpty()) {
            final Map<String, List<String>> headersClone = new HashMap<>(headers);
            if (excludeSensitiveHeaders) {
                headersClone.keySet().removeIf(AUTHORIZATION_HEADER);
            }
            if (filter != null) {
                headersClone.entrySet().removeIf(entry -> filter.shouldExcludeHeader(entry.getKey()));
            }
            auditInfo.put(REST_REQUEST_HEADERS, headersClone);
        }
    }

    public void addRestMethod(final RestRequest.Method method) {
        if (method != null) {
            auditInfo.put(REST_REQUEST_METHOD, method);
        }
    }

    /** Maximum length of the untrusted {@link #REQUEST_FAILURE_DETAILS} message. */
    static final int MAX_FAILURE_MESSAGE_LENGTH = 2048;

    /**
     * Sets {@link #REST_RESPONSE_STATUS}: the HTTP status code the client received for this query
     * (e.g. {@code 200}, {@code 429}). Present on every {@link AuditCategory#QUERY_COMPLETED} record,
     * success or failure.
     */
    public void addResponseStatus(int status) {
        auditInfo.put(REST_RESPONSE_STATUS, status);
    }

    /** {@code success} or {@code failure}; the outcome facet on a QUERY_COMPLETED record. */
    public void addRequestResult(String result) {
        if (result != null) {
            auditInfo.put(REQUEST_RESULT, result);
        }
    }

    /** Query-level execution time, measured across the completed action. */
    public void addRequestDurationMillis(long durationMillis) {
        auditInfo.put(REQUEST_DURATION_MILLIS, durationMillis);
    }

    /**
     * Adds the nested {@link #REQUEST_FAILURE_DETAILS} object whose presence signals a failed query.
     * The {@code message} is untrusted (a cancellation reason can be caller-written), so it is
     * whitespace-collapsed and bounded to {@link #MAX_FAILURE_MESSAGE_LENGTH}; it is never parsed.
     */
    public void addQueryFailureDetails(String type, String source, String message) {
        Map<String, Object> details = new HashMap<>(4);
        if (type != null) {
            details.put("type", type);
        }
        if (source != null) {
            details.put("source", source);
        }
        if (message != null && !message.isEmpty()) {
            String collapsed = message.replaceAll("\\s+", " ").trim();
            details.put("message", truncate(collapsed, MAX_FAILURE_MESSAGE_LENGTH));
        }
        auditInfo.put(REQUEST_FAILURE_DETAILS, details);
    }

    /**
     * Adds the nested {@link #QUERY_WLM} object. {@code workloadGroupId} is client-asserted (the
     * {@code workloadGroupId} header carries it verbatim, with no entitlement check). The resource
     * fields are present only when workload management acted and reported them. Null fields are omitted.
     */
    public void addQueryWlm(
        String workloadGroupId,
        String resiliencyMode,
        String resourceType,
        Double resourceLimit,
        Double resourceThreshold,
        Double resourceUsage
    ) {
        Map<String, Object> wlm = new HashMap<>(6);
        if (workloadGroupId != null) {
            wlm.put("workload_group_id", workloadGroupId);
        }
        if (resiliencyMode != null) {
            wlm.put("resiliency_mode", resiliencyMode);
        }
        if (resourceType != null) {
            wlm.put("resource_type", resourceType);
        }
        if (resourceLimit != null) {
            wlm.put("resource_limit", resourceLimit);
        }
        if (resourceThreshold != null) {
            wlm.put("resource_threshold", resourceThreshold);
        }
        if (resourceUsage != null) {
            wlm.put("resource_usage", resourceUsage);
        }
        if (!wlm.isEmpty()) {
            auditInfo.put(QUERY_WLM, wlm);
        }
    }

    void addRestRequestInfo(final SecurityRequest request, final AuditConfig.Filter filter) {
        if (request != null) {
            final String path = request.path().toString();
            addPath(path);
            addRestHeaders(request.getHeaders(), filter.shouldExcludeSensitiveHeaders(), filter);
            addRestParams(request.params(), filter);
            addRestMethod(request.method());

            // Extract User-Agent as a top-level field for easy filtering.
            // Respects the ignore_headers configuration — uses the actual header key from the
            // request (e.g. "User-Agent") for the exclusion check, consistent with addRestHeaders().
            Map<String, List<String>> headers = request.getHeaders();
            if (headers != null) {
                headers.entrySet().stream().filter(e -> "user-agent".equalsIgnoreCase(e.getKey())).findFirst().ifPresent(entry -> {
                    // Gate on the actual header key so casing matches what addRestHeaders() uses
                    if (!filter.shouldExcludeHeader(entry.getKey())) {
                        List<String> values = entry.getValue();
                        if (values != null && !values.isEmpty()) {
                            addUserAgent(values.get(0));
                        }
                    }
                });
            }

            if (filter.shouldLogRequestBody() && !filter.isBodyExcluded(path)) {

                if (!(request instanceof OpenSearchRequest)) {
                    // The request body is only available on some request sources
                    return;
                }

                final OpenSearchRequest securityRestRequest = (OpenSearchRequest) request;
                final RestRequest restRequest = securityRestRequest.breakEncapsulationForRequest();

                if (!(restRequest.hasContentOrSourceParam())) {
                    // If there is no content, don't attempt to save any body information
                    return;
                }

                try {
                    final Tuple<MediaType, BytesReference> xContentTuple = restRequest.contentOrSourceParam();
                    final String requestBody = XContentHelper.convertToJson(xContentTuple.v2(), false, xContentTuple.v1());
                    if (path != null
                        && requestBody != null
                        && SENSITIVE_PATHS.matcher(path).matches()
                        && requestBody.contains(SENSITIVE_KEY)) {
                        auditInfo.put(REQUEST_BODY, SENSITIVE_REPLACEMENT_VALUE);
                    } else {
                        auditInfo.put(REQUEST_BODY, requestBody);
                    }
                } catch (Exception e) {
                    auditInfo.put(REQUEST_BODY, "ERROR: Unable to generate request body");
                    log.error("Error while generating request body for audit log", e);
                }
            }
        }
    }

    public void addTransportHeaders(Map<String, String> headers, boolean excludeSensitiveHeaders) {
        if (headers != null && !headers.isEmpty()) {
            final Map<String, String> headersClone = new HashMap<>(headers);
            if (excludeSensitiveHeaders) {
                headersClone.keySet().removeIf(AUTHORIZATION_HEADER);
            }
            auditInfo.put(TRANSPORT_REQUEST_HEADERS, headersClone);
        }
    }

    public void addComplianceOperation(Operation op) {
        if (op != null) {
            auditInfo.put(COMPLIANCE_OPERATION, op);
        }
    }

    public void addComplianceDocVersion(long version) {
        auditInfo.put(COMPLIANCE_DOC_VERSION, version);
    }

    public void addSettingsChanges(List<Map<String, Object>> changes) {
        if (changes != null && !changes.isEmpty()) {
            auditInfo.put(SETTINGS_CHANGES, changes);
        }
    }

    // --- Resource Sharing audit field setters ---

    public void addResourceId(String resourceId) {
        if (resourceId != null && !resourceId.isEmpty()) {
            auditInfo.put(RESOURCE_ID, resourceId);
        }
    }

    public void addResourceType(String resourceType) {
        if (resourceType != null && !resourceType.isEmpty()) {
            auditInfo.put(RESOURCE_TYPE, resourceType);
        }
    }

    public void addResourceIndex(String resourceIndex) {
        if (resourceIndex != null && !resourceIndex.isEmpty()) {
            auditInfo.put(RESOURCE_INDEX, resourceIndex);
        }
    }

    public void addResourceAccessResult(String result) {
        if (result != null && !result.isEmpty()) {
            auditInfo.put(RESOURCE_ACCESS_RESULT, result);
        }
    }

    public void addResourceSharingAction(String action) {
        if (action != null && !action.isEmpty()) {
            auditInfo.put(RESOURCE_SHARING_ACTION, action);
        }
    }

    public void addResourceSharingResult(String result) {
        if (result != null && !result.isEmpty()) {
            auditInfo.put(RESOURCE_SHARING_RESULT, result);
        }
    }

    public void addResourceRecipientsAdded(String recipients) {
        if (recipients != null && !recipients.isEmpty()) {
            auditInfo.put(RESOURCE_RECIPIENTS_ADDED, recipients);
        }
    }

    public void addResourceRecipientsRevoked(String recipients) {
        if (recipients != null && !recipients.isEmpty()) {
            auditInfo.put(RESOURCE_RECIPIENTS_REVOKED, recipients);
        }
    }

    public void addResourceShareWith(String shareWith) {
        if (shareWith != null && !shareWith.isEmpty()) {
            auditInfo.put(RESOURCE_SHARE_WITH, shareWith);
        }
    }

    // --- Audit field enrichment methods ---

    public void addUserAgent(String userAgent) {
        if (userAgent != null && !userAgent.isEmpty()) {
            auditInfo.put(USER_AGENT, userAgent);
        }
    }

    public void addUserRoles(Set<String> roles) {
        if (roles != null && !roles.isEmpty()) {
            auditInfo.put(USER_ROLES, List.copyOf(new TreeSet<>(roles)));
        }
    }

    public void addAuthMethod(String method) {
        if (method != null && !method.isEmpty()) {
            auditInfo.put(AUTH_METHOD, method);
        }
    }

    public Map<String, Object> getAsMap() {
        return new HashMap<>(this.auditInfo);
    }

    public String getInitiatingUser() {
        return (String) this.auditInfo.get(REQUEST_INITIATING_USER);
    }

    public String getEffectiveUser() {
        return (String) this.auditInfo.get(REQUEST_EFFECTIVE_USER);
    }

    public String getRequestType() {
        return (String) this.auditInfo.get(TRANSPORT_REQUEST_TYPE);
    }

    public RestRequest.Method getRequestMethod() {
        return (RestRequest.Method) this.auditInfo.get(REST_REQUEST_METHOD);
    }

    public AuditCategory getCategory() {
        return msgCategory;
    }

    public Origin getOrigin() {
        return (Origin) this.auditInfo.get(ORIGIN);
    }

    public String getPrivilege() {
        return (String) this.auditInfo.get(PRIVILEGE);
    }

    public String getExceptionStackTrace() {
        return (String) this.auditInfo.get(EXCEPTION);
    }

    public String getRequestBody() {
        return (String) this.auditInfo.get(REQUEST_BODY);
    }

    public String getNodeId() {
        return (String) this.auditInfo.get(NODE_ID);
    }

    public String getDocId() {
        return (String) this.auditInfo.get(ID);
    }

    @Override
    public String toString() {
        try {
            return JsonXContent.contentBuilder().map(getAsMap()).toString();
        } catch (final IOException e) {
            throw ExceptionsHelper.convertToOpenSearchException(e);
        }
    }

    public List<String> toJsonSplitIndices(final int maximumIndexCharsPerMessage) {
        // early-exit and don't split if the maximum is set to the default value
        if (maximumIndexCharsPerMessage == Integer.MAX_VALUE) {
            return List.of(toJson());
        }

        final List<String> indices = Arrays.asList((String[]) auditInfo.getOrDefault(INDICES, new String[0]));
        final List<String> resolvedIndices = Arrays.asList((String[]) auditInfo.getOrDefault(RESOLVED_INDICES, new String[0]));

        // Calculates sum and max at the same time
        final IntSummaryStatistics indicesCharsStats = indices.stream().mapToInt(String::length).summaryStatistics();
        final IntSummaryStatistics resolvedIndicesCharsStats = resolvedIndices.stream().mapToInt(String::length).summaryStatistics();

        final long totalIndexChars = indicesCharsStats.getSum() + resolvedIndicesCharsStats.getSum();

        // Only split if there are too many characters
        if (totalIndexChars < maximumIndexCharsPerMessage) {
            return List.of(toJson());
        }

        auditInfo.put(SPLIT_MESSAGE_IDENTIFIER, UUID.randomUUID().toString());

        final int longestIndexName = Math.max(indicesCharsStats.getMax(), resolvedIndicesCharsStats.getMax());

        // How many index names we can safely include without exceeding maximumIndexCharsPerMessage.
        // This may cause some messages to be smaller than they need to be, but simplifies processing logic compared to
        // inspecting the length of each index name individually.
        final int maximumIndicesPerMessage = maximumIndexCharsPerMessage / longestIndexName;

        final List<String> splitMessages = new ArrayList<>();

        int indicesRemaining = indices.size();
        int resolvedIndicesRemaining = resolvedIndices.size();

        while (indicesRemaining + resolvedIndicesRemaining > 0) {
            List<String> indicesPartition;
            List<String> resolvedIndicesPartition;

            // Process all indices first before starting on resolvedIndices.
            if (indicesRemaining > 0) {
                // Grab the next sublist of up to maximumIndicesPerMessage length
                final int fromIndex = indices.size() - indicesRemaining;
                indicesPartition = indices.subList(fromIndex, Math.min(indices.size(), fromIndex + maximumIndicesPerMessage));

                // If there weren't enough indices to reach the maximum, add resolved indices up to the maximum
                if (indicesPartition.size() < maximumIndicesPerMessage) {
                    resolvedIndicesPartition = resolvedIndices.subList(
                        resolvedIndices.size() - resolvedIndicesRemaining,
                        Math.min(resolvedIndices.size(), maximumIndicesPerMessage - indicesPartition.size())
                    );
                } else { // Otherwise, don't include any resolvedIndices in this split message
                    resolvedIndicesPartition = Collections.emptyList();
                }
            } else { // Only resolvedIndices remain
                indicesPartition = Collections.emptyList();

                // Grab the next sublist of up to maximumIndicesPerMessage length
                final int fromIndex = resolvedIndices.size() - resolvedIndicesRemaining;
                resolvedIndicesPartition = resolvedIndices.subList(
                    fromIndex,
                    Math.min(resolvedIndices.size(), fromIndex + maximumIndicesPerMessage)
                );
            }

            indicesRemaining -= indicesPartition.size();
            resolvedIndicesRemaining -= resolvedIndicesPartition.size();

            // Create and add new split message with the indices and resolvedIndices partitions
            splitMessages.add(getSplitMessage(indicesPartition, resolvedIndicesPartition));
        }

        return splitMessages;
    }

    private String getSplitMessage(final List<String> indices, final List<String> resolvedIndices) {
        // Create a shallow copy of the audit message information, which will have indices information overwritten
        final HashMap<String, Object> splitAuditInfo = new HashMap<>(auditInfo);

        // If either indices or resolvedIndices is empty, remove the corresponding field from the split message.
        // Otherwise, overwrite the shallow copy with the split lists.
        if (CollectionUtils.isEmpty(indices)) {
            splitAuditInfo.remove(INDICES);
        } else {
            splitAuditInfo.put(INDICES, indices);
        }

        if (CollectionUtils.isEmpty(resolvedIndices)) {
            splitAuditInfo.remove(RESOLVED_INDICES);
        } else {
            splitAuditInfo.put(RESOLVED_INDICES, resolvedIndices);
        }

        try {
            return JsonXContent.contentBuilder().map(splitAuditInfo).toString();
        } catch (IOException e) {
            throw ExceptionsHelper.convertToOpenSearchException(e);
        }
    }

    public String toPrettyString() {
        try {
            return JsonXContent.contentBuilder().prettyPrint().map(getAsMap()).toString();
        } catch (final IOException e) {
            throw ExceptionsHelper.convertToOpenSearchException(e);
        }
    }

    public String toText() {
        StringBuilder builder = new StringBuilder();
        for (Entry<String, Object> entry : getAsMap().entrySet()) {
            addIfNonEmpty(builder, entry.getKey(), stringOrNull(entry.getValue()));
        }
        return builder.toString();
    }

    public final String toJson() {
        return this.toString();
    }

    public String toUrlParameters() {
        URIBuilder builder = new URIBuilder();
        for (Entry<String, Object> entry : getAsMap().entrySet()) {
            builder.addParameter(entry.getKey(), stringOrNull(entry.getValue()));
        }
        return builder.toString();
    }

    protected static void addIfNonEmpty(StringBuilder builder, String key, String value) {
        if (!Strings.isEmpty(value)) {
            if (builder.length() > 0) {
                builder.append("\n");
            }
            builder.append(key).append(": ").append(value);
        }
    }

    private String currentTime() {
        DateTime dt = new DateTime(DateTimeZone.UTC);
        return DEFAULT_FORMAT.print(dt);
    }

    private String formatTime(long epoch) {
        DateTime dt = new DateTime(epoch, DateTimeZone.UTC);
        return DEFAULT_FORMAT.print(dt);
    }

    protected String stringOrNull(Object object) {
        if (object == null) {
            return null;
        }

        return String.valueOf(object);
    }
}
