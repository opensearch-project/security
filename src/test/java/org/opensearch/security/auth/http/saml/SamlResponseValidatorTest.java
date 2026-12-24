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

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import com.google.common.base.Throwables;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.http.saml.SamlResponseValidator.SamlValidationException;
import org.opensearch.security.auth.http.saml.SamlResponseValidator.ValidatedResponse;
import org.opensearch.security.ssl.CertificatesRule;

import net.shibboleth.shared.xml.SerializeSupport;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.schema.impl.XSStringBuilder;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.AttributeValue;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.AuthnContext;
import org.opensaml.saml.saml2.core.AuthnContextClassRef;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.saml.saml2.encryption.Encrypter;
import org.opensaml.security.credential.BasicCredential;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.encryption.support.DataEncryptionParameters;
import org.opensaml.xmlsec.encryption.support.EncryptionConstants;
import org.opensaml.xmlsec.encryption.support.KeyEncryptionParameters;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.Signer;
import org.w3c.dom.Element;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.opensearch.security.auth.http.saml.MockSamlIdpServer.createSamlElement;
import static org.junit.Assert.assertThrows;

public class SamlResponseValidatorTest {

    private static final String IDP_ENTITY_ID = "https://idp.example.com/metadata";
    private static final String SP_ENTITY_ID = "opensearch-saml";
    private static final String ACS_URL = "https://dashboards.example.com/_opendistro/_security/saml/acs";
    private static final String REQUEST_ID = "_request-1";
    private static final String ROLES_ATTRIBUTE = "roles";
    private static final Instant NOW = Instant.parse("2026-06-01T10:00:00Z");

    @ClassRule
    public static final CertificatesRule certificatesRule = new CertificatesRule();

    private static BasicX509Credential idpSigningCredential;
    private static X509Certificate idpCertificate;
    private static BasicX509Credential otherSigningCredential;
    private static KeyPair spEncryptionKeyPair;

    @BeforeClass
    public static void setUpKeys() throws Exception {
        HTTPSamlAuthenticator.ensureOpenSamlInitialization();

        idpCertificate = certificatesRule.x509AccessCertificate();
        idpSigningCredential = new BasicX509Credential(idpCertificate, certificatesRule.accessCertificatePrivateKey());

        KeyPair otherCaKeyPair = certificatesRule.generateKeyPair();
        var otherKeyAndCertificate = certificatesRule.generateAccessCertificate(otherCaKeyPair);
        otherSigningCredential = new BasicX509Credential(
            certificatesRule.toX509Certificate(otherKeyAndCertificate.v2()),
            otherKeyAndCertificate.v1()
        );

        spEncryptionKeyPair = certificatesRule.generateKeyPair();
    }

    @Test
    public void acceptsValidSignedAssertion() throws Exception {
        ValidatedResponse validated = validate(new TestResponse().build());

        assertThat(validated.nameId(), is("horst"));
        assertThat(validated.nameIdFormat(), is(NameID.EMAIL));
        assertThat(validated.sessionIndex(), is("session-1"));
        assertThat(validated.sessionNotOnOrAfter(), is(NOW.plus(Duration.ofHours(8))));
        assertThat(validated.attributes().get(ROLES_ATTRIBUTE), equalTo(List.of("admin", "reader")));
    }

    @Test
    public void validatesSignatureWithForeignContextClassLoader() throws Exception {
        String samlResponse = new TestResponse().build();
        Thread thread = Thread.currentThread();
        ClassLoader originalClassLoader = thread.getContextClassLoader();
        // Like a request thread of an OpenSearch node, which does not see the classes of the plugin
        thread.setContextClassLoader(new URLClassLoader(new URL[0], null));
        try {
            assertThat(validate(samlResponse).nameId(), is("horst"));
            assertThat(thread.getContextClassLoader().getParent(), nullValue());
        } finally {
            thread.setContextClassLoader(originalClassLoader);
        }
    }

    @Test
    public void acceptsSignedResponseWithUnsignedAssertion() throws Exception {
        TestResponse response = new TestResponse();
        response.signAssertion = false;
        response.signResponse = true;

        assertThat(validate(response.build()).nameId(), is("horst"));
    }

    @Test
    public void rejectsResponseWithoutSignature() {
        TestResponse response = new TestResponse();
        response.signAssertion = false;

        assertRejected(response.build(), "No Signature found");
    }

    @Test
    public void rejectsSignatureByKeyNotInMetadata() {
        TestResponse response = new TestResponse();
        response.signingCredential = otherSigningCredential;

        assertRejected(response.build(), "Signature validation failed");
    }

    @Test
    public void rejectsAssertionChangedAfterSigning() {
        String tampered = decode(new TestResponse().build()).replace("horst", "admin");

        assertRejected(encode(tampered), "Signature validation failed");
    }

    @Test
    public void rejectsSecondAssertion() {
        TestResponse response = new TestResponse();
        response.addSecondAssertion = true;

        assertRejected(response.build(), "must contain 1 Assertion");
    }

    @Test
    public void rejectsWrongAudience() {
        TestResponse response = new TestResponse();
        response.audience = "some-other-sp";

        assertRejected(response.build(), "is not a valid audience");
    }

    @Test
    public void rejectsWrongDestination() {
        TestResponse response = new TestResponse();
        response.destination = "https://evil.example.com/acs";

        assertRejected(response.build(), "instead of https://evil.example.com/acs");
    }

    @Test
    public void rejectsWrongIssuer() {
        TestResponse response = new TestResponse();
        response.issuer = "https://other-idp.example.com";

        assertRejected(response.build(), "Invalid issuer");
    }

    @Test
    public void rejectsInResponseToOfAnotherRequest() {
        assertRejected(new TestResponse().build(), "_other-request", "does not match the ID of the AuthNRequest");
    }

    @Test
    public void rejectsUnsolicitedResponseWithInResponseTo() {
        assertRejected(new TestResponse().build(), null, "while no InResponseTo was expected");
    }

    @Test
    public void acceptsUnsolicitedResponseWithoutInResponseTo() throws Exception {
        TestResponse response = new TestResponse();
        response.inResponseTo = null;

        assertThat(validate(response.build(), null, defaultSettings()).nameId(), is("horst"));
    }

    @Test
    public void allowsClockSkewOfThreeMinutes() throws Exception {
        TestResponse response = new TestResponse();
        response.notOnOrAfter = NOW.minus(Duration.ofSeconds(179));

        assertThat(validate(response.build()).nameId(), is("horst"));
    }

    @Test
    public void rejectsExpiredConditionsBeyondClockSkew() {
        TestResponse response = new TestResponse();
        response.notOnOrAfter = NOW.minus(Duration.ofSeconds(181));

        assertRejected(response.build(), "expired");
    }

    @Test
    public void rejectsSubjectConfirmationForOtherRecipient() {
        TestResponse response = new TestResponse();
        response.recipient = "https://evil.example.com/acs";

        assertRejected(response.build(), "doesn't match a valid Recipient");
    }

    @Test
    public void rejectsDuplicatedAttributeName() {
        TestResponse response = new TestResponse();
        response.duplicateRolesAttribute = true;

        assertRejected(response.build(), "duplicated Name");
    }

    @Test
    public void mergesDuplicatedAttributeNameWhenAllowed() throws Exception {
        TestResponse response = new TestResponse();
        response.duplicateRolesAttribute = true;
        SamlSettings settings = settings(Settings.builder().put("validator.security.allow_duplicated_attribute_name", "true").build());

        ValidatedResponse validated = validate(response.build(), REQUEST_ID, settings);

        assertThat(validated.attributes().get(ROLES_ATTRIBUTE), equalTo(List.of("admin", "reader", "admin", "reader")));
    }

    @Test
    public void rejectsSchemaViolation() {
        String xml = decode(new TestResponse().build());
        // The schema requires the Issuer of the Response before its Status; OpenSAML's unmarshaller accepts either order
        int issuerStart = xml.indexOf("<saml2:Issuer");
        int issuerEnd = xml.indexOf("</saml2:Issuer>", issuerStart) + "</saml2:Issuer>".length();
        String issuer = xml.substring(issuerStart, issuerEnd);
        String reordered = (xml.substring(0, issuerStart) + xml.substring(issuerEnd)).replace(
            "</saml2p:Status>",
            "</saml2p:Status>" + issuer
        );

        assertRejected(encode(reordered), "saml-schema-protocol-2.0.xsd");
    }

    @Test
    public void skipsStrictChecksWhenStrictIsOff() throws Exception {
        TestResponse response = new TestResponse();
        response.audience = "some-other-sp";
        SamlSettings settings = settings(Settings.builder().put("validator.strict", "false").build());

        assertThat(validate(response.build(), REQUEST_ID, settings).nameId(), is("horst"));
    }

    @Test
    public void rejectsUnsignedAssertionWhenSignedAssertionsAreRequired() {
        TestResponse response = new TestResponse();
        response.signAssertion = false;
        response.signResponse = true;
        SamlSettings settings = settings(Settings.builder().put("validator.security.want_assertions_signed", "true").build());

        SamlValidationException e = assertThrows(SamlValidationException.class, () -> validate(response.build(), REQUEST_ID, settings));
        assertThat(e.getMessage(), containsString("Assertion of the Response is not signed"));
    }

    @Test
    public void decryptsAssertionEncryptedWithRsaOaep() throws Exception {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        assertThat(validate(response.build(), REQUEST_ID, settingsWithSpKey()).nameId(), is("horst"));
    }

    @Test
    public void decryptsAssertionEncryptedWithRsa15ForBackwardsCompatibility() throws Exception {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15;

        assertThat(validate(response.build(), REQUEST_ID, settingsWithSpKey()).nameId(), is("horst"));
    }

    @Test
    public void rejectsEncryptedAssertionWithoutSpKey() {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        assertRejected(response.build(), "No private key available for decrypt");
    }

    @Test
    public void rejectsExpiredConditionsInEncryptedAssertion() {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;
        response.notOnOrAfter = NOW.minus(Duration.ofMinutes(10));

        SamlValidationException e = assertThrows(
            SamlValidationException.class,
            () -> validate(response.build(), REQUEST_ID, settingsWithSpKey())
        );
        assertThat(e.getMessage(), containsString("expired"));
    }

    @Test
    public void rejectsFailedStatus() {
        TestResponse response = new TestResponse();
        response.statusCode = StatusCode.REQUESTER;

        assertRejected(response.build(), "was not Success, was " + StatusCode.REQUESTER);
    }

    @Test
    public void rejectsForgedAssertionThatWrapsTheSignedOne() {
        String xml = decode(new TestResponse().build());
        String signedAssertion = assertionElement(xml);
        String forgedAssertion = signedAssertion.replace("_assertion-1", "_forged").replace("horst", "admin");
        String extensions = "<saml2p:Extensions>" + signedAssertion + "</saml2p:Extensions>";
        String wrapped = xml.replace(signedAssertion, forgedAssertion).replace("<saml2p:Status>", extensions + "<saml2p:Status>");

        assertRejected(encode(wrapped), "must contain 1 Assertion");
    }

    @Test
    public void rejectsForgedAssertionWithSignatureOfAnotherElement() {
        String forged = decode(new TestResponse().build()).replace("ID=\"_assertion-1\"", "ID=\"_forged\"").replace("horst", "admin");

        assertRejected(encode(forged), "Found an invalid Signed Element");
    }

    @Test
    public void readsWholeValuesWithXmlComments() throws Exception {
        // The signature stays valid because canonicalization drops comments, so an attacker can add them to a signed response
        String withComments = decode(new TestResponse().build()).replace("horst", "ho<!-- -->rst").replace("reader", "rea<!-- -->der");

        ValidatedResponse validated = validate(encode(withComments));

        assertThat(validated.nameId(), is("horst"));
        assertThat(validated.attributes().get(ROLES_ATTRIBUTE), equalTo(List.of("admin", "reader")));
    }

    @Test
    public void rejectsDoctype() {
        String xml = decode(new TestResponse().build());
        String withDoctype = xml.replaceFirst("<saml2p:Response", "<!DOCTYPE Response [<!ENTITY user \"admin\">]><saml2p:Response");

        SamlValidationException e = assertThrows(SamlValidationException.class, () -> validate(encode(withDoctype)));
        assertThat(Throwables.getRootCause(e).getMessage(), containsString("DOCTYPE"));
    }

    @Test
    public void acceptsSignatureByAnyCertificateInMetadata() throws Exception {
        X509Certificate otherCertificate = otherSigningCredential.getEntityCertificate();
        SamlSettings settings = settings(Settings.EMPTY, List.of(otherCertificate, idpCertificate));

        assertThat(validate(new TestResponse().build(), REQUEST_ID, settings).nameId(), is("horst"));
    }

    @Test
    public void decryptsNameId() throws Exception {
        TestResponse response = new TestResponse();
        response.nameIdKeyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        ValidatedResponse validated = validate(response.build(), REQUEST_ID, settingsWithSpKey());

        assertThat(validated.nameId(), is("horst"));
        assertThat(validated.nameIdFormat(), is(NameID.EMAIL));
    }

    @Test
    public void rejectsEncryptedNameIdWithoutSpKey() {
        TestResponse response = new TestResponse();
        response.nameIdKeyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        assertRejected(response.build(), "Key is required in order to decrypt the NameID.");
    }

    @Test
    public void rejectsConditionsThatAreNotYetValid() {
        TestResponse response = new TestResponse();
        response.notBefore = NOW.plus(Duration.ofSeconds(181));

        assertRejected(response.build(), "not yet valid");
    }

    @Test
    public void rejectsExpiredSession() {
        TestResponse response = new TestResponse();
        response.sessionNotOnOrAfter = NOW.minus(Duration.ofSeconds(181));

        assertRejected(response.build(), "based on the SessionNotOnOrAfter");
    }

    @Test
    public void rejectsUnsignedMessageWhenSignedMessagesAreRequired() {
        assertRejectedWithSetting(
            "validator.security.want_messages_signed",
            new TestResponse().build(),
            "Message of the Response is not signed"
        );
    }

    @Test
    public void rejectsUnencryptedAssertionWhenEncryptedAssertionsAreRequired() {
        assertRejectedWithSetting(
            "validator.security.want_assertions_encrypted",
            new TestResponse().build(),
            "assertion of the Response is not encrypted"
        );
    }

    @Test
    public void acceptsRsaSha1SignatureForBackwardsCompatibility() throws Exception {
        TestResponse response = new TestResponse();
        response.signatureAlgorithm = SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1;

        assertThat(validate(response.build()).nameId(), is("horst"));
    }

    @Test
    public void rejectsRsaSha1SignatureWhenDeprecatedAlgorithmsAreRejected() {
        // The algorithm is checked before the signature, so the signature does not have to match the changed algorithm
        String rsaSha1 = decode(new TestResponse().build()).replace(
            SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256,
            SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1
        );

        assertRejectedWithSetting("validator.security.reject_deprecated_alg", encode(rsaSha1), "Found a deprecated algorithm");
    }

    private static String assertionElement(String xml) {
        String endTag = "</saml2:Assertion>";
        return xml.substring(xml.indexOf("<saml2:Assertion"), xml.indexOf(endTag) + endTag.length());
    }

    private static ValidatedResponse validate(String samlResponse) throws SamlValidationException {
        return validate(samlResponse, REQUEST_ID, defaultSettings());
    }

    private static ValidatedResponse validate(String samlResponse, String requestId, SamlSettings settings) throws SamlValidationException {
        return new SamlResponseValidator(settings, Clock.fixed(NOW, ZoneOffset.UTC)).validate(samlResponse, requestId, ACS_URL);
    }

    private static void assertRejected(String samlResponse, String expectedMessage) {
        assertRejected(samlResponse, REQUEST_ID, expectedMessage);
    }

    private static void assertRejected(String samlResponse, String requestId, String expectedMessage) {
        SamlValidationException e = assertThrows(SamlValidationException.class, () -> validate(samlResponse, requestId, defaultSettings()));
        assertThat(e.getMessage(), containsString(expectedMessage));
    }

    /**
     * @param enabledSetting the setting that causes the rejection when it is true; the response is valid without it
     */
    private static void assertRejectedWithSetting(String enabledSetting, String samlResponse, String expectedMessage) {
        SamlSettings settings = settings(Settings.builder().put(enabledSetting, "true").build());
        SamlValidationException e = assertThrows(SamlValidationException.class, () -> validate(samlResponse, REQUEST_ID, settings));
        assertThat(e.getMessage(), containsString(expectedMessage));
    }

    private static SamlSettings defaultSettings() {
        return settings(Settings.EMPTY);
    }

    private static SamlSettings settings(Settings authDomainSettings) {
        return settings(authDomainSettings, List.of(idpCertificate));
    }

    private static SamlSettings settings(Settings authDomainSettings, List<X509Certificate> idpSigningCertificates) {
        return new SamlSettings(
            IDP_ENTITY_ID,
            "https://idp.example.com/sso",
            "https://idp.example.com/slo",
            idpSigningCertificates,
            SP_ENTITY_ID,
            ACS_URL,
            null,
            SamlValidatorSettings.fromAuthDomainSettings(authDomainSettings)
        );
    }

    private static SamlSettings settingsWithSpKey() {
        SamlSettings settings = defaultSettings();
        return new SamlSettings(
            settings.idpEntityId(),
            settings.idpSingleSignOnServiceUrl(),
            settings.idpSingleLogoutServiceUrl(),
            settings.idpSigningCertificates(),
            settings.spEntityId(),
            settings.assertionConsumerServiceUrl(),
            spEncryptionKeyPair.getPrivate(),
            settings.validator()
        );
    }

    private static String decode(String base64) {
        return new String(Base64.getDecoder().decode(base64), StandardCharsets.UTF_8);
    }

    private static String encode(String xml) {
        return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Builds a response as an IdP would send it; the defaults describe a valid login of "horst".
     */
    private static final class TestResponse {
        String issuer = IDP_ENTITY_ID;
        String destination = ACS_URL;
        String recipient = ACS_URL;
        String audience = SP_ENTITY_ID;
        String inResponseTo = REQUEST_ID;
        String statusCode = StatusCode.SUCCESS;
        Instant notBefore = NOW.minus(Duration.ofMinutes(1));
        Instant notOnOrAfter = NOW.plus(Duration.ofMinutes(5));
        Instant sessionNotOnOrAfter = NOW.plus(Duration.ofHours(8));
        boolean signAssertion = true;
        boolean signResponse = false;
        boolean addSecondAssertion = false;
        boolean duplicateRolesAttribute = false;
        String signatureAlgorithm = SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
        String keyTransportAlgorithm = null;
        String nameIdKeyTransportAlgorithm = null;
        Credential signingCredential = idpSigningCredential;

        String build() {
            try {
                Response response = createSamlElement(Response.class);
                response.setID("_response-1");
                response.setVersion(SAMLVersion.VERSION_20);
                response.setIssueInstant(NOW);
                response.setDestination(destination);
                response.setInResponseTo(inResponseTo);
                response.setIssuer(issuer());
                response.setStatus(status());

                Assertion assertion = assertion("_assertion-1");
                Signature assertionSignature = signAssertion ? signature() : null;
                assertion.setSignature(assertionSignature);
                marshall(assertion);
                if (assertionSignature != null) {
                    Signer.signObject(assertionSignature);
                }

                if (keyTransportAlgorithm != null) {
                    response.getEncryptedAssertions().add(encrypter(keyTransportAlgorithm).encrypt(assertion));
                } else {
                    response.getAssertions().add(assertion);
                }
                if (addSecondAssertion) {
                    response.getAssertions().add(assertion("_assertion-2"));
                }

                Signature responseSignature = signResponse ? signature() : null;
                response.setSignature(responseSignature);
                Element element = marshall(response);
                if (responseSignature != null) {
                    Signer.signObject(responseSignature);
                }
                return encode(SerializeSupport.nodeToString(element));
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        private Assertion assertion(String id) throws Exception {
            Assertion assertion = createSamlElement(Assertion.class);
            assertion.setID(id);
            assertion.setVersion(SAMLVersion.VERSION_20);
            assertion.setIssueInstant(NOW);
            assertion.setIssuer(issuer());
            assertion.setSubject(subject());
            assertion.setConditions(conditions());
            assertion.getAuthnStatements().add(authnStatement());
            assertion.getAttributeStatements().add(attributeStatement());
            return assertion;
        }

        private Issuer issuer() {
            Issuer issuerElement = createSamlElement(Issuer.class);
            issuerElement.setValue(issuer);
            return issuerElement;
        }

        private Status status() {
            Status status = createSamlElement(Status.class);
            StatusCode code = createSamlElement(StatusCode.class);
            code.setValue(statusCode);
            status.setStatusCode(code);
            return status;
        }

        private Subject subject() throws Exception {
            NameID nameId = createSamlElement(NameID.class);
            nameId.setFormat(NameID.EMAIL);
            nameId.setValue("horst");

            SubjectConfirmationData data = createSamlElement(SubjectConfirmationData.class);
            data.setRecipient(recipient);
            data.setInResponseTo(inResponseTo);
            data.setNotOnOrAfter(NOW.plus(Duration.ofMinutes(5)));

            SubjectConfirmation subjectConfirmation = createSamlElement(SubjectConfirmation.class);
            subjectConfirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
            subjectConfirmation.setSubjectConfirmationData(data);

            Subject subject = createSamlElement(Subject.class);
            if (nameIdKeyTransportAlgorithm != null) {
                subject.setEncryptedID(encrypter(nameIdKeyTransportAlgorithm).encrypt(nameId));
            } else {
                subject.setNameID(nameId);
            }
            subject.getSubjectConfirmations().add(subjectConfirmation);
            return subject;
        }

        private Conditions conditions() {
            Audience audienceElement = createSamlElement(Audience.class);
            audienceElement.setURI(audience);
            AudienceRestriction audienceRestriction = createSamlElement(AudienceRestriction.class);
            audienceRestriction.getAudiences().add(audienceElement);

            Conditions conditions = createSamlElement(Conditions.class);
            conditions.setNotBefore(notBefore);
            conditions.setNotOnOrAfter(notOnOrAfter);
            conditions.getAudienceRestrictions().add(audienceRestriction);
            return conditions;
        }

        private AuthnStatement authnStatement() {
            AuthnContextClassRef classRef = createSamlElement(AuthnContextClassRef.class);
            classRef.setURI(AuthnContext.PASSWORD_AUTHN_CTX);
            AuthnContext authnContext = createSamlElement(AuthnContext.class);
            authnContext.setAuthnContextClassRef(classRef);

            AuthnStatement authnStatement = createSamlElement(AuthnStatement.class);
            authnStatement.setAuthnInstant(NOW);
            authnStatement.setSessionIndex("session-1");
            authnStatement.setSessionNotOnOrAfter(sessionNotOnOrAfter);
            authnStatement.setAuthnContext(authnContext);
            return authnStatement;
        }

        private AttributeStatement attributeStatement() {
            AttributeStatement attributeStatement = createSamlElement(AttributeStatement.class);
            attributeStatement.getAttributes().add(rolesAttribute());
            if (duplicateRolesAttribute) {
                attributeStatement.getAttributes().add(rolesAttribute());
            }
            return attributeStatement;
        }

        private static Attribute rolesAttribute() {
            Attribute attribute = createSamlElement(Attribute.class);
            attribute.setName(ROLES_ATTRIBUTE);
            List<XMLObject> values = new ArrayList<>();
            for (String role : List.of("admin", "reader")) {
                XSString value = new XSStringBuilder().buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
                value.setValue(role);
                values.add(value);
            }
            attribute.getAttributeValues().addAll(values);
            return attribute;
        }

        private Signature signature() {
            Signature signature = createSamlElement(Signature.class);
            signature.setSigningCredential(signingCredential);
            signature.setSignatureAlgorithm(signatureAlgorithm);
            signature.setCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
            return signature;
        }

        private static Encrypter encrypter(String keyTransportAlgorithm) {
            DataEncryptionParameters dataParameters = new DataEncryptionParameters();
            dataParameters.setAlgorithm(EncryptionConstants.ALGO_ID_BLOCKCIPHER_AES128);
            KeyEncryptionParameters keyParameters = new KeyEncryptionParameters();
            keyParameters.setEncryptionCredential(new BasicCredential(spEncryptionKeyPair.getPublic()));
            keyParameters.setAlgorithm(keyTransportAlgorithm);
            Encrypter encrypter = new Encrypter(dataParameters, keyParameters);
            encrypter.setKeyPlacement(Encrypter.KeyPlacement.INLINE);
            return encrypter;
        }

        private static Element marshall(XMLObject object) throws Exception {
            return XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(object).marshall(object);
        }
    }
}
