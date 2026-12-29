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

import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Base64;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.security.ssl.CertificatesRule;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.Assert.assertThrows;

public class PemKeyReaderBase64CertificateTest {

    @ClassRule
    public static final CertificatesRule certificatesRule = new CertificatesRule();

    private static X509Certificate certificate;
    private static String base64Certificate;

    @BeforeClass
    public static void encodeCertificate() throws Exception {
        certificate = certificatesRule.x509AccessCertificate();
        base64Certificate = Base64.getMimeEncoder().encodeToString(certificate.getEncoded());
    }

    @Test
    public void loadsBase64Certificate() throws Exception {
        assertThat(PemKeyReader.loadCertificateFromBase64(base64Certificate), equalTo(certificate));
    }

    @Test
    public void loadsCertificateWithPemHeader() throws Exception {
        String pem = "-----BEGIN CERTIFICATE-----\n" + base64Certificate + "\n-----END CERTIFICATE-----\n";

        assertThat(PemKeyReader.loadCertificateFromBase64(pem), equalTo(certificate));
    }

    @Test
    public void rejectsEmptyValue() {
        assertRejected(null, "The certificate is empty.");
        assertRejected(" \n", "The certificate is empty.");
    }

    @Test
    public void rejectsInvalidBase64() {
        assertRejected("A", "The certificate is not valid Base64.");
    }

    @Test
    public void rejectsDataThatIsNotACertificate() {
        String encodedText = Base64.getEncoder().encodeToString("no certificate".getBytes(StandardCharsets.UTF_8));

        assertThrows(CertificateException.class, () -> PemKeyReader.loadCertificateFromBase64(encodedText));
    }

    private static void assertRejected(String encodedCertificate, String expectedMessage) {
        CertificateException e = assertThrows(CertificateException.class, () -> PemKeyReader.loadCertificateFromBase64(encodedCertificate));
        assertThat(e.getMessage(), equalTo(expectedMessage));
    }
}
