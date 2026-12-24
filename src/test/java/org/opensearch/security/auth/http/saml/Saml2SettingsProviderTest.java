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

package org.opensearch.security.auth.http.saml;

import java.io.StringReader;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.stream.Collectors;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.ssl.CertificatesRule;

import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.metadata.resolver.impl.DOMMetadataResolver;
import org.w3c.dom.Element;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.junit.Assert.assertThrows;

public class Saml2SettingsProviderTest {

    private static final String IDP_ENTITY_ID = "https://idp.example.com";
    private static final String BROKEN_CERTIFICATE = Base64.getEncoder().encodeToString("no certificate".getBytes());

    @ClassRule
    public static final CertificatesRule certificatesRule = new CertificatesRule();

    private static X509Certificate certificate;
    private static String base64Certificate;

    @BeforeClass
    public static void setUp() throws Exception {
        HTTPSamlAuthenticator.ensureOpenSamlInitialization();
        certificate = certificatesRule.x509AccessCertificate();
        base64Certificate = Base64.getMimeEncoder().encodeToString(certificate.getEncoded());
    }

    @Test
    public void readsSigningCertificate() throws Exception {
        assertThat(settingsForCertificates(base64Certificate).idpSigningCertificates(), contains(certificate));
    }

    @Test
    public void readsSigningCertificateWithPemHeader() throws Exception {
        String pem = "-----BEGIN CERTIFICATE-----\n" + base64Certificate + "\n-----END CERTIFICATE-----";

        assertThat(settingsForCertificates(pem).idpSigningCertificates(), contains(certificate));
    }

    @Test
    public void skipsInvalidSigningCertificatesNextToValidOne() throws Exception {
        SamlSettings settings = settingsForCertificates("", BROKEN_CERTIFICATE, base64Certificate);

        assertThat(settings.idpSigningCertificates(), contains(certificate));
    }

    @Test
    public void failsWithoutValidSigningCertificate() {
        SamlConfigException e = assertThrows(SamlConfigException.class, () -> settingsForCertificates("", BROKEN_CERTIFICATE));

        assertThat(e.getMessage(), containsString(IDP_ENTITY_ID));
    }

    private static SamlSettings settingsForCertificates(String... certificates) throws Exception {
        String keyDescriptors = Arrays.stream(certificates)
            .map(
                value -> "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
                    + value
                    + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
            )
            .collect(Collectors.joining());
        String metadata = """
            <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s">
              <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                %s
                <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s/sso"/>
              </md:IDPSSODescriptor>
            </md:EntityDescriptor>
            """.formatted(IDP_ENTITY_ID, keyDescriptors, IDP_ENTITY_ID);
        Element element = XMLObjectProviderRegistrySupport.getParserPool().parse(new StringReader(metadata)).getDocumentElement();
        DOMMetadataResolver metadataResolver = new DOMMetadataResolver(element);
        metadataResolver.setId("test");
        metadataResolver.initialize();

        Settings settings = Settings.builder()
            .put("idp.entity_id", IDP_ENTITY_ID)
            .put("sp.entity_id", "opensearch-saml")
            .put("kibana_url", "https://dashboards.example.com")
            .build();
        return new Saml2SettingsProvider(settings, metadataResolver, null).get();
    }
}
