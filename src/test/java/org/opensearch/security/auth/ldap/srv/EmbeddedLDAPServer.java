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

package org.opensearch.security.auth.ldap.srv;

public class EmbeddedLDAPServer {

    private final LdapServer s;

    public EmbeddedLDAPServer() {
        this.s = new LdapServer();
    }

    /**
     * @param serverKeyStore classpath base name of the key store with the server certificate
     */
    public EmbeddedLDAPServer(String serverKeyStore) {
        this.s = new LdapServer(serverKeyStore);
    }

    public int applyLdif(final String... ldifFile) throws Exception {
        return s.start(ldifFile);
    }

    public void start() throws Exception {

    }

    public void stop() throws Exception {
        s.stop();
    }

    public int getLdapPort() {
        return s.getLdapPort();
    }

    public int getLdapsPort() {
        return s.getLdapsPort();
    }
}
