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

package org.opensearch.security.tools;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;

/**
 * {@code securityadmin.sh} rejects contradicting or incomplete key store and trust store options before it connects anywhere.
 * The test JVMs register no configured PKCS#11 provider, so {@code -kst PKCS11} and {@code -tst PKCS11} end at that check.
 */
public class SecurityAdminOptionsTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private PrintStream originalOut;

    @Before
    public void captureOutput() {
        originalOut = System.out;
        System.setOut(new PrintStream(out, true, UTF_8));
    }

    @After
    public void restoreOutput() {
        System.setOut(originalOut);
    }

    @Test
    public void requiresKeyMaterial() throws Exception {
        assertRejected("Specify at least -ks, -cert, or -kst PKCS11", "-ts", "truststore.bcfks");
    }

    @Test
    public void rejectsKeyStoreFileWithPkcs11KeyStore() throws Exception {
        assertRejected(
            "Do not specify -ks together with -kst PKCS11",
            "-ks",
            "keystore.bcfks",
            "-kst",
            "PKCS11",
            "-ts",
            "truststore.bcfks"
        );
    }

    @Test
    public void rejectsPkcs11KeyStoreWithoutPkcs11Provider() throws Exception {
        assertRejected("No PKCS#11 provider is registered in the JVM; cannot use -kst PKCS11", "-kst", "PKCS11", "-ts", "truststore.bcfks");
    }

    @Test
    public void requiresTrustMaterial() throws Exception {
        assertRejected("Specify at least -ts, -cacert, or -tst PKCS11", "-ks", "keystore.bcfks");
    }

    @Test
    public void rejectsTrustStoreFileWithPkcs11TrustStore() throws Exception {
        assertRejected(
            "Do not specify -ts together with -tst PKCS11",
            "-ks",
            "keystore.bcfks",
            "-ts",
            "truststore.bcfks",
            "-tst",
            "PKCS11"
        );
    }

    @Test
    public void rejectsPkcs11TrustStoreWithoutPkcs11Provider() throws Exception {
        assertRejected("No PKCS#11 provider is registered in the JVM; cannot use -tst PKCS11", "-ks", "keystore.bcfks", "-tst", "PKCS11");
    }

    @Test
    public void requiresKeyTogetherWithCertificate() throws Exception {
        assertRejected("-cert and -key must both be specified together", "-cert", "kirk.pem", "-cacert", "root-ca.pem");
    }

    private void assertRejected(final String reason, final String... args) throws Exception {
        assertThat(SecurityAdmin.execute(args), is(-1));
        assertThat(out.toString(UTF_8), containsString("ERR: Parsing failed.  Reason: " + reason));
    }
}
