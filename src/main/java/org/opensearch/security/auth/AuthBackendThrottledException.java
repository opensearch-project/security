/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auth;

/**
 * Thrown by an authentication backend that cannot run a check now, for example
 * when the internal backend's limit on concurrent password verifications
 * rejects an authentication attempt.
 *
 * <p>Callers MUST differentiate this from authentication failure so that:
 * <ul>
 *   <li>The later auth domains are still tried; if none of them authenticates
 *       the request, the caller responds with 429 Too Many Requests rather
 *       than 401 or a challenge.</li>
 *   <li>The failure listeners of the throttled backend are not notified, and
 *       the request does not count against its IP address -- throttling is
 *       not a credential failure and must not lock out legitimate clients
 *       during load spikes. A later backend that runs its check and fails
 *       still notifies its own failure listeners.</li>
 * </ul>
 */
public class AuthBackendThrottledException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public AuthBackendThrottledException(String message) {
        super(message);
    }

    /**
     * Flow-control exception thrown under high load for semaphore-saturation
     * signaling. The throw site is always the same (PasswordVerificationThrottle),
     * so the stack trace adds no diagnostic value while adding measurable
     * CPU/GC cost when the system is already under stress. Suppress it.
     *
     * Same pattern as Netty's StacklessClosedChannelException.
     */
    @Override
    public synchronized Throwable fillInStackTrace() {
        return this;
    }
}
