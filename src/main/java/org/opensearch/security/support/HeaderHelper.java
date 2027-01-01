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

package org.opensearch.security.support;

import java.io.Serializable;

import com.google.common.base.Strings;

import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.auditlog.AuditLog.Origin;
import org.opensearch.security.user.User;

public class HeaderHelper {

    /**
     * Checks the immediate transport peer. A node in this cluster can forward a request
     * that originally arrived over REST and still carries {@link Origin#REST}.
     */
    public static boolean isLocalClusterNodeRequest(final ThreadContext context) {
        return context.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST) == Boolean.TRUE;
    }

    /**
     * Requires {@link Origin#LOCAL} and either direct execution or a transport hop
     * from a node in this cluster. Direct execution includes an absent channel marker.
     */
    public static boolean isLocallyInitiatedRequest(final ThreadContext context) {
        return Origin.LOCAL.toString().equals(context.getTransient(ConfigConstants.OPENDISTRO_SECURITY_ORIGIN))
            && (isLocalClusterNodeRequest(context) || isDirectRequest(context));
    }

    public static boolean isDirectRequest(final ThreadContext context) {

        return "direct".equals(context.getTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE))
            || context.getTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE) == null;
    }

    public static boolean isExtensionRequest(final ThreadContext context) {
        return context.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_EXTENSION_REQUEST) == Boolean.TRUE;
    }

    public static boolean isInternalOrPluginRequest(final ThreadContext threadContext) {
        // If user is empty, this indicates a system-level request which should be permitted
        // If the requests originates from a plugin this will also return true
        final User user = (User) threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);

        if (user == null || user.isPluginUser()) {
            return true;
        }

        return false;
    }

    /** Only honor the exact value "true" on requests allowed to supply internal security headers. */
    public static boolean isPrivilegedConfigRequest(final ThreadContext context) {
        return "true".equals(getSafeFromHeader(context, ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER));
    }

    public static String getSafeFromHeader(final ThreadContext context, final String headerName) {

        if (context == null || headerName == null || headerName.isEmpty()) {
            return null;
        }

        if (isLocalClusterNodeRequest(context) || isRemoteClusterNodeRequest(context) || isDirectRequest(context)) {
            return context.getHeader(headerName);
        }

        return null;
    }

    public static Serializable deserializeSafeFromHeader(final ThreadContext context, final String headerName) {

        final String objectAsBase64 = getSafeFromHeader(context, headerName);

        if (!Strings.isNullOrEmpty(objectAsBase64)) {
            return Base64Helper.deserializeObject(objectAsBase64);
        }

        return null;
    }

    /** Returns true for plaintext transport requests admitted by dual mode. TLS requests on the same node return false. */
    public static boolean isDualModeRequest(final ThreadContext context) {
        return context.getTransient(ConfigConstants.SECURITY_SSL_DUAL_MODE_SKIP_SECURITY) == Boolean.TRUE;
    }

    public static boolean isRemoteClusterNodeRequest(final ThreadContext context) {
        return context.getTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST) == Boolean.TRUE;
    }
}
