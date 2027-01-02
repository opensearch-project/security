/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.security.auth.ldap2;

import java.util.ArrayList;
import java.util.List;

import org.junit.rules.ExternalResource;

import org.opensearch.security.auth.Destroyable;

/** Close each test's LDAP pools even when the test expects authentication to fail. */
public final class LdapBackendCleanup extends ExternalResource {
    private final List<Destroyable> backends = new ArrayList<>();

    <T extends Destroyable> T track(T backend) {
        backends.add(backend);
        return backend;
    }

    @Override
    protected void after() {
        backends.forEach(Destroyable::destroy);
    }
}
