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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.ssl.CertificatesRule;

import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.AuthnContextComparisonTypeEnumeration;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.LogoutRequest;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.crypto.XMLSigningUtil;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.w3c.dom.Element;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.Assert.assertThrows;

public class SamlRequestsTest {

    private static final String IDP_ENTITY_ID = "https://idp.example.com/metadata";
    private static final String SSO_URL = "https://idp.example.com/sso";
    private static final String SLO_URL = "https://idp.example.com/slo";
    private static final String SP_ENTITY_ID = "opensearch-saml";
    private static final String ACS_URL = "https://dashboards.example.com/_opendistro/_security/saml/acs";
    private static final String RSA_SHA256 = SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;

    @ClassRule
    public static final CertificatesRule certificatesRule = new CertificatesRule();

    private static X509Certificate spCertificate;
    private static PrivateKey spSigningKey;

    @BeforeClass
    public static void setUp() throws Exception {
        HTTPSamlAuthenticator.ensureOpenSamlInitialization();
        spCertificate = certificatesRule.x509AccessCertificate();
        spSigningKey = certificatesRule.accessCertificatePrivateKey();
    }

    @Test
    public void buildsAuthnRequestForThisServiceProvider() throws Exception {
        SamlRequests.AuthnRequestRedirect redirect = new SamlRequests(settings(SSO_URL, null, Settings.EMPTY), RSA_SHA256).authnRequest(
            true
        );

        Map<String, String> query = query(redirect.location());
        AuthnRequest authnRequest = (AuthnRequest) decode(query.get("SAMLRequest"));

        assertThat(redirect.location(), startsWith(SSO_URL + "?SAMLRequest="));
        assertThat(authnRequest.getID(), is(redirect.id()));
        assertThat(authnRequest.getDestination(), is(SSO_URL));
        assertThat(authnRequest.getAssertionConsumerServiceURL(), is(ACS_URL));
        assertThat(authnRequest.getProtocolBinding(), is(SAMLConstants.SAML2_POST_BINDING_URI));
        assertThat(authnRequest.getIssuer().getValue(), is(SP_ENTITY_ID));
        assertThat(authnRequest.isForceAuthn(), is(true));
        assertThat(authnRequest.getNameIDPolicy().getFormat(), is(NameID.UNSPECIFIED));
        assertThat(authnRequest.getNameIDPolicy().getAllowCreate(), is(true));
        assertThat(authnRequest.getRequestedAuthnContext(), nullValue());
        assertThat(query.containsKey("Signature"), is(false));
    }

    @Test
    public void appliesValidatorSettingsToAuthnRequest() throws Exception {
        Settings validator = Settings.builder()
            .put("validator.unique_id_prefix", "OS_")
            .put("validator.sp.nameidformat", NameID.PERSISTENT)
            .put("validator.security.requested_authncontext", "urn:a,urn:b")
            .put("validator.security.requested_authncontextcomparison", "minimum")
            .build();

        SamlRequests.AuthnRequestRedirect redirect = new SamlRequests(settings(SSO_URL, null, validator), RSA_SHA256).authnRequest(false);
        AuthnRequest authnRequest = (AuthnRequest) decode(query(redirect.location()).get("SAMLRequest"));

        assertThat(redirect.id(), startsWith("OS_"));
        assertThat(authnRequest.isForceAuthn(), is(false));
        assertThat(authnRequest.getNameIDPolicy().getFormat(), is(NameID.PERSISTENT));
        assertThat(authnRequest.getRequestedAuthnContext().getComparison(), is(AuthnContextComparisonTypeEnumeration.MINIMUM));
        assertThat(
            authnRequest.getRequestedAuthnContext().getAuthnContextClassRefs().stream().map(ref -> ref.getURI()).toList(),
            equalTo(List.of("urn:a", "urn:b"))
        );
    }

    @Test
    public void appliesAuthnContextComparison() throws Exception {
        Map<String, AuthnContextComparisonTypeEnumeration> comparisons = Map.of(
            "exact",
            AuthnContextComparisonTypeEnumeration.EXACT,
            "minimum",
            AuthnContextComparisonTypeEnumeration.MINIMUM,
            "maximum",
            AuthnContextComparisonTypeEnumeration.MAXIMUM,
            "better",
            AuthnContextComparisonTypeEnumeration.BETTER
        );

        for (Map.Entry<String, AuthnContextComparisonTypeEnumeration> comparison : comparisons.entrySet()) {
            SamlRequests requests = new SamlRequests(settings(SSO_URL, null, authnContextComparison(comparison.getKey())), RSA_SHA256);
            AuthnRequest authnRequest = (AuthnRequest) decode(query(requests.authnRequest(false).location()).get("SAMLRequest"));

            assertThat(authnRequest.getRequestedAuthnContext().getComparison(), is(comparison.getValue()));
        }
    }

    @Test
    public void rejectsUnknownAuthnContextComparison() {
        SamlSettings settings = settings(SSO_URL, null, authnContextComparison("stronger"));

        IllegalArgumentException e = assertThrows(
            IllegalArgumentException.class,
            () -> new SamlRequests(settings, RSA_SHA256).authnRequest(false)
        );
        assertThat(e.getMessage(), containsString("validator.security.requested_authncontextcomparison"));
    }

    @Test
    public void requestsEncryptedNameIdWhenRequired() throws Exception {
        Settings validator = Settings.builder().put("validator.security.want_nameid_encrypted", "true").build();

        String location = new SamlRequests(settings(SSO_URL, null, validator), RSA_SHA256).authnRequest(false).location();
        AuthnRequest authnRequest = (AuthnRequest) decode(query(location).get("SAMLRequest"));

        assertThat(authnRequest.getNameIDPolicy().getFormat(), is(NameID.ENCRYPTED));
    }

    @Test
    public void appendsRequestToExistingIdpQuery() throws Exception {
        SamlRequests.AuthnRequestRedirect redirect = new SamlRequests(settings(SSO_URL + "?tenant=a", null, Settings.EMPTY), RSA_SHA256)
            .authnRequest(false);

        assertThat(redirect.location(), startsWith(SSO_URL + "?tenant=a&SAMLRequest="));
    }

    @Test
    public void signsRedirectQueryWithSpKey() throws Exception {
        SamlRequests.AuthnRequestRedirect redirect = new SamlRequests(settings(SSO_URL, spSigningKey, Settings.EMPTY), RSA_SHA256)
            .authnRequest(false);

        String rawQuery = URI.create(redirect.location()).getRawQuery();
        String signedPart = rawQuery.substring(0, rawQuery.indexOf("&Signature="));
        Map<String, String> query = query(redirect.location());

        assertThat(query.get("SigAlg"), is(RSA_SHA256));
        boolean valid = XMLSigningUtil.verifyWithURI(
            new BasicX509Credential(spCertificate),
            RSA_SHA256,
            Base64.getDecoder().decode(query.get("Signature")),
            signedPart.getBytes(StandardCharsets.UTF_8)
        );
        assertThat(valid, is(true));
    }

    @Test
    public void buildsLogoutRequestWithoutUnspecifiedFormat() throws Exception {
        String location = new SamlRequests(settings(SSO_URL, null, Settings.EMPTY), RSA_SHA256).logoutRequestLocation(
            "horst",
            NameID.UNSPECIFIED,
            "session-1"
        );
        LogoutRequest logoutRequest = (LogoutRequest) decode(query(location).get("SAMLRequest"));

        assertThat(location, startsWith(SLO_URL + "?SAMLRequest="));
        assertThat(logoutRequest.getDestination(), is(SLO_URL));
        assertThat(logoutRequest.getIssuer().getValue(), is(SP_ENTITY_ID));
        assertThat(logoutRequest.getNameID().getValue(), is("horst"));
        assertThat(logoutRequest.getNameID().getFormat(), nullValue());
        assertThat(logoutRequest.getSessionIndexes().get(0).getValue(), is("session-1"));
    }

    @Test
    public void usesConfiguredFormatInLogoutRequestWithoutFormat() throws Exception {
        Settings validator = Settings.builder().put("validator.sp.nameidformat", NameID.PERSISTENT).build();

        String location = new SamlRequests(settings(SSO_URL, null, validator), RSA_SHA256).logoutRequestLocation("horst", null, null);
        LogoutRequest logoutRequest = (LogoutRequest) decode(query(location).get("SAMLRequest"));

        assertThat(logoutRequest.getNameID().getFormat(), is(NameID.PERSISTENT));
    }

    @Test
    public void usesIdpEntityIdInLogoutRequestWithoutNameId() throws Exception {
        String location = new SamlRequests(settings(SSO_URL, null, Settings.EMPTY), RSA_SHA256).logoutRequestLocation(null, null, null);
        LogoutRequest logoutRequest = (LogoutRequest) decode(query(location).get("SAMLRequest"));

        assertThat(logoutRequest.getNameID().getValue(), is(IDP_ENTITY_ID));
        assertThat(logoutRequest.getNameID().getFormat(), is(NameID.ENTITY));
        assertThat(logoutRequest.getSessionIndexes().isEmpty(), is(true));
    }

    @Test
    public void acceptsIdpUrlWithCharactersThatAreInvalidInUris() throws Exception {
        for (String ssoUrl : List.of(SSO_URL + "?app=a|b", SSO_URL + "?app=a b")) {
            String location = new SamlRequests(settings(ssoUrl, null, Settings.EMPTY), RSA_SHA256).authnRequest(false).location();

            assertThat(location, startsWith(ssoUrl + "&SAMLRequest="));
        }
    }

    @Test
    public void rejectsUnknownSignatureAlgorithm() {
        IllegalArgumentException e = assertThrows(
            IllegalArgumentException.class,
            () -> SamlRequests.requireSignatureAlgorithm("http://example.com/no-such-algorithm")
        );
        assertThat(e.getMessage(), containsString("sp.signature_algorithm"));
    }

    private static Settings authnContextComparison(String comparison) {
        return Settings.builder()
            .put("validator.security.requested_authncontext", "urn:a")
            .put("validator.security.requested_authncontextcomparison", comparison)
            .build();
    }

    private static SamlSettings settings(String ssoUrl, PrivateKey signingKey, Settings authDomainSettings) {
        return new SamlSettings(
            IDP_ENTITY_ID,
            ssoUrl,
            SLO_URL,
            List.of(),
            SP_ENTITY_ID,
            ACS_URL,
            signingKey,
            null,
            SamlValidatorSettings.fromAuthDomainSettings(authDomainSettings),
            false
        );
    }

    private static Map<String, String> query(String location) {
        Map<String, String> parameters = new LinkedHashMap<>();
        for (String parameter : URI.create(location).getRawQuery().split("&")) {
            String[] keyAndValue = parameter.split("=", 2);
            parameters.put(keyAndValue[0], URLDecoder.decode(keyAndValue[1], StandardCharsets.UTF_8));
        }
        return parameters;
    }

    private static XMLObject decode(String samlRequest) throws Exception {
        byte[] deflated = Base64.getDecoder().decode(samlRequest);
        ByteArrayOutputStream inflated = new ByteArrayOutputStream();
        try (InflaterInputStream in = new InflaterInputStream(new ByteArrayInputStream(deflated), new Inflater(true))) {
            in.transferTo(inflated);
        }
        Element element = XMLObjectProviderRegistrySupport.getParserPool()
            .parse(new ByteArrayInputStream(inflated.toByteArray()))
            .getDocumentElement();
        return XMLObjectSupport.getUnmarshaller(element).unmarshall(element);
    }
}
