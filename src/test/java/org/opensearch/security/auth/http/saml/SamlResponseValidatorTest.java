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
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.Consumer;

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
import org.opensaml.saml.saml2.core.EncryptedAttribute;
import org.opensaml.saml.saml2.core.EncryptedID;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.StatusMessage;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.saml.saml2.encryption.Encrypter;
import org.opensaml.security.credential.BasicCredential;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.encryption.EncryptedKey;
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
    public void decryptsRsaOaepInFipsMode() throws Exception {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        assertThat(validate(response.build(), REQUEST_ID, settingsWithSpKey(true)).nameId(), is("horst"));
    }

    @Test
    public void refusesRsa15KeyTransportInFipsMode() {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;
        // Encrypting with RSA-1_5 is refused in FIPS mode, so the algorithm URI is changed after encryption. The URI is
        // refused before any decryption, so the response does not have to be decryptable.
        String rsa15 = encode(
            decode(response.build()).replace(
                EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP,
                EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15
            )
        );

        SamlValidationException e = assertThrows(SamlValidationException.class, () -> validate(rsa15, REQUEST_ID, settingsWithSpKey(true)));
        assertThat(
            e.getMessage(),
            is("The assertion is encrypted with " + EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15 + ", which is not accepted.")
        );
    }

    @Test
    public void rejectsEncryptedAssertionWithoutSpKey() {
        TestResponse response = new TestResponse();
        response.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        assertRejected(response.build(), "No private key to decrypt the assertion is configured. Set sp.encryption_private_key.");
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
        SamlSettings settings = settings(Settings.EMPTY, List.of(otherCertificate, idpCertificate), false);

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
    public void refusesRsa15KeyTransportOfNameIdInFipsMode() {
        TestResponse response = new TestResponse();
        response.nameIdKeyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;
        // Encrypting with RSA-1_5 is refused in FIPS mode, so only the algorithm URI names it
        response.declaredNameIdKeyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15;

        SamlValidationException e = assertThrows(
            SamlValidationException.class,
            () -> validate(response.build(), REQUEST_ID, settingsWithSpKey(true))
        );
        assertThat(
            e.getMessage(),
            is("The NameID is encrypted with " + EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15 + ", which is not accepted.")
        );
    }

    @Test
    public void rejectsEncryptedNameIdWithoutSpKey() {
        TestResponse response = new TestResponse();
        response.nameIdKeyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        assertRejected(response.build(), "No private key to decrypt the NameID is configured. Set sp.encryption_private_key.");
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

    @Test
    public void rejectsResponseAndAssertionWithSameId() {
        TestResponse response = new TestResponse();
        response.signResponse = true;
        String sameId = decode(response.build()).replace("_response-1", "_assertion-1");

        assertRejected(encode(sameId), "Duplicated ID");
    }

    @Test
    public void rejectsSecondSignatureOfSameElement() {
        String xml = decode(new TestResponse().build());
        String signature = element(xml, "ds:Signature");

        assertRejected(encode(xml.replace(signature, signature + signature)), "Duplicated ID");
    }

    @Test
    public void rejectsSignedElementWithoutId() {
        String withoutId = decode(new TestResponse().build()).replace(" ID=\"_assertion-1\"", "");

        assertRejected(encode(withoutId), "Signed Element must contain an ID");
    }

    @Test
    public void rejectsSignatureWithSeveralReferences() {
        String xml = decode(new TestResponse().build());
        String reference = element(xml, "ds:Reference");

        assertRejected(encode(xml.replace(reference, reference + reference)), "Unexpected number of Reference nodes");
    }

    @Test
    public void rejectsSignatureOutsideOfResponseAndAssertion() {
        String xml = decode(new TestResponse().build());
        String signature = element(xml, "ds:Signature");
        String extensions = "<saml2p:Extensions>" + signature + "</saml2p:Extensions>";
        String moved = xml.replace(signature, "").replace("<saml2p:Status>", extensions + "<saml2p:Status>");

        assertRejected(encode(moved), "Invalid Signature Element");
    }

    @Test
    public void rejectsSignatureThatViolatesSamlProfile() {
        // The SAML profile forbids Object elements, which could hide the content that was really signed
        String withObject = decode(new TestResponse().build()).replace("</ds:Signature>", "<ds:Object/></ds:Signature>");

        assertRejected(encode(withObject), "does not meet the SAML signature profile");
    }

    @Test
    public void rejectsRsaMd5Signature() {
        String rsaMd5 = decode(new TestResponse().build()).replace(
            SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256,
            SignatureConstants.ALGO_ID_SIGNATURE_NOT_RECOMMENDED_RSA_MD5
        );

        SamlValidationException e = assertThrows(SamlValidationException.class, () -> validate(encode(rsaMd5)));
        assertThat(Throwables.getRootCause(e).getMessage(), containsString("forbidden to use algorithm"));
    }

    @Test
    public void rejectsSubjectConfirmationWithoutRecipient() {
        assertChangedAssertionRejected(
            assertion -> subjectConfirmationData(assertion).setRecipient(null),
            "SubjectConfirmationData doesn't contain a Recipient"
        );
    }

    @Test
    public void rejectsSubjectConfirmationForAnotherRequest() {
        String expectedMessage = "SubjectConfirmationData has an invalid InResponseTo value";

        assertChangedAssertionRejected(assertion -> subjectConfirmationData(assertion).setInResponseTo("_other-request"), expectedMessage);
        assertChangedAssertionRejected(assertion -> subjectConfirmationData(assertion).setInResponseTo(null), expectedMessage);
    }

    @Test
    public void rejectsSubjectConfirmationWithoutExpiry() {
        assertChangedAssertionRejected(
            assertion -> subjectConfirmationData(assertion).setNotOnOrAfter(null),
            "SubjectConfirmationData doesn't contain a NotOnOrAfter attribute"
        );
    }

    @Test
    public void rejectsExpiredSubjectConfirmation() {
        assertChangedAssertionRejected(
            assertion -> subjectConfirmationData(assertion).setNotOnOrAfter(NOW.minus(Duration.ofSeconds(181))),
            "SubjectConfirmationData is no longer valid"
        );
    }

    @Test
    public void rejectsSubjectConfirmationThatIsNotYetValid() {
        assertChangedAssertionRejected(
            assertion -> subjectConfirmationData(assertion).setNotBefore(NOW.plus(Duration.ofSeconds(181))),
            "SubjectConfirmationData is not yet valid"
        );
    }

    @Test
    public void rejectsAssertionWithoutUsableBearerConfirmation() {
        String expectedMessage = "A valid SubjectConfirmation was not found";

        assertChangedAssertionRejected(
            assertion -> subjectConfirmation(assertion).setMethod(SubjectConfirmation.METHOD_HOLDER_OF_KEY),
            expectedMessage
        );
        assertChangedAssertionRejected(assertion -> subjectConfirmation(assertion).setSubjectConfirmationData(null), expectedMessage);
    }

    @Test
    public void rejectsMessageThatIsNotAResponse() {
        String logoutResponse = decode(new TestResponse().build()).replace("saml2p:Response", "saml2p:LogoutResponse");

        assertRejected(encode(logoutResponse), "The SAML message is not a Response.");
    }

    @Test
    public void rejectsIncompleteBase64() {
        assertRejected("A", "could not be base64 decoded");
    }

    @Test
    public void rejectsResponseWithoutId() {
        String withoutId = decode(new TestResponse().build()).replace(" ID=\"_response-1\"", "");

        assertRejected(encode(withoutId), "Missing ID attribute on SAML Response.");
    }

    @Test
    public void rejectsUnsupportedSamlVersion() {
        TestResponse response = new TestResponse();
        response.responseChange = r -> r.setVersion(SAMLVersion.VERSION_11);

        assertRejected(response.build(), "Unsupported SAML Version on Response.");
        assertChangedAssertionRejected(assertion -> assertion.setVersion(SAMLVersion.VERSION_11), "Unsupported SAML Version on Assertion.");
    }

    @Test
    public void rejectsResponseWithoutStatus() {
        TestResponse response = new TestResponse();
        response.responseChange = r -> r.setStatus(null);

        assertRejected(response.build(), "Missing Status on response.");
    }

    @Test
    public void namesStatusMessageOfFailedLogin() {
        TestResponse response = new TestResponse();
        response.statusCode = StatusCode.RESPONDER;
        response.responseChange = r -> {
            StatusMessage statusMessage = createSamlElement(StatusMessage.class);
            statusMessage.setValue("Account locked");
            r.getStatus().setStatusMessage(statusMessage);
        };

        assertRejected(response.build(), StatusCode.RESPONDER + " -> Account locked.");
    }

    @Test
    public void rejectsResponseWithoutAssertion() {
        TestResponse response = new TestResponse();
        response.responseChange = r -> r.getAssertions().clear();

        assertRejected(response.build(), "must contain 1 Assertion");
    }

    @Test
    public void rejectsAssertionOutsideOfItsPlaceInTheResponse() {
        String xml = decode(new TestResponse().build());
        String assertion = assertionElement(xml);
        String extensions = "<saml2p:Extensions>" + assertion + "</saml2p:Extensions>";
        String moved = xml.replace(assertion, "").replace("<saml2p:Status>", extensions + "<saml2p:Status>");

        assertRejected(encode(moved), "must contain 1 Assertion");
    }

    @Test
    public void rejectsAssertionWithoutConditions() {
        assertChangedAssertionRejected(assertion -> assertion.setConditions(null), "must include a Conditions element");
    }

    @Test
    public void rejectsAssertionWithoutAuthnStatement() {
        assertChangedAssertionRejected(assertion -> assertion.getAuthnStatements().clear(), "must include an AuthnStatement element");
    }

    @Test
    public void rejectsEncryptedAttribute() throws Exception {
        EncryptedAttribute encryptedAttribute = TestResponse.encrypter(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP)
            .encrypt(TestResponse.rolesAttribute());

        assertChangedAssertionRejected(
            assertion -> assertion.getAttributeStatements().get(0).getEncryptedAttributes().add(encryptedAttribute),
            "There is an EncryptedAttribute in the Response"
        );
    }

    @Test
    public void rejectsEmptyDestination() {
        String emptyDestination = decode(new TestResponse().build()).replace("Destination=\"" + ACS_URL + "\"", "Destination=\"\"");

        assertRejected(encode(emptyDestination), "empty Destination value");
    }

    @Test
    public void rejectsSecondIssuerOfResponse() {
        String xml = decode(new TestResponse().build());
        String responseIssuer = element(xml, "saml2:Issuer");
        String withSecondIssuer = xml.replaceFirst("<saml2p:Status>", responseIssuer + "<saml2p:Status>");

        assertRejectedWithoutSchemaValidation(encode(withSecondIssuer), "Issuer of the Response is multiple.");
    }

    @Test
    public void rejectsAssertionWithoutIssuer() {
        TestResponse response = new TestResponse();
        response.assertionChange = assertion -> assertion.setIssuer(null);

        assertRejectedWithoutSchemaValidation(response.build(), "Issuer of the Assertion not found or multiple.");
    }

    @Test
    public void rejectsAssertionWithoutNameId() {
        assertChangedAssertionRejected(assertion -> assertion.getSubject().setNameID(null), "No name id found in Document.");
    }

    @Test
    public void acceptsAssertionWithoutNameIdWhenNotRequired() throws Exception {
        TestResponse response = new TestResponse();
        response.assertionChange = assertion -> assertion.getSubject().setNameID(null);
        SamlSettings settings = settings(Settings.builder().put("validator.security.want_nameid", "false").build());

        ValidatedResponse validated = validate(response.build(), REQUEST_ID, settings);

        assertThat(validated.nameId(), nullValue());
        assertThat(validated.nameIdFormat(), nullValue());
        assertThat(validated.attributes().get(ROLES_ATTRIBUTE), equalTo(List.of("admin", "reader")));
    }

    @Test
    public void rejectsEmptyNameId() {
        assertChangedAssertionRejected(assertion -> assertion.getSubject().getNameID().setValue(""), "An empty NameID value found.");
    }

    @Test
    public void rejectsNameIdForAnotherServiceProvider() {
        assertChangedAssertionRejected(
            assertion -> assertion.getSubject().getNameID().setSPNameQualifier("some-other-sp"),
            "SPNameQualifier value mismatch"
        );
    }

    @Test
    public void rejectsUnencryptedNameIdWhenEncryptedNameIdsAreRequired() {
        assertRejectedWithSetting(
            "validator.security.want_nameid_encrypted",
            new TestResponse().build(),
            "NameID of the Response is not encrypted"
        );
    }

    @Test
    public void rejectsContentEncryptedForAnotherKey() throws Exception {
        SamlSettings settings = settingsWithSpKey(certificatesRule.generateKeyPair().getPrivate(), false);
        TestResponse encryptedAssertion = new TestResponse();
        encryptedAssertion.keyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;
        TestResponse encryptedNameId = new TestResponse();
        encryptedNameId.nameIdKeyTransportAlgorithm = EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP;

        SamlValidationException assertionFailure = assertThrows(
            SamlValidationException.class,
            () -> validate(encryptedAssertion.build(), REQUEST_ID, settings)
        );
        SamlValidationException nameIdFailure = assertThrows(
            SamlValidationException.class,
            () -> validate(encryptedNameId.build(), REQUEST_ID, settings)
        );

        assertThat(assertionFailure.getMessage(), containsString("could not be decrypted"));
        assertThat(nameIdFailure.getMessage(), containsString("Not able to decrypt the EncryptedID"));
    }

    private static String assertionElement(String xml) {
        return element(xml, "saml2:Assertion");
    }

    /**
     * @return the first element with this name, as text
     */
    private static String element(String xml, String qualifiedName) {
        String endTag = "</" + qualifiedName + ">";
        int start = xml.indexOf("<" + qualifiedName);
        return xml.substring(start, xml.indexOf(endTag, start) + endTag.length());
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

    /**
     * The assertion is signed after the change, so nothing but the expected check can reject it.
     */
    private static void assertChangedAssertionRejected(Consumer<Assertion> assertionChange, String expectedMessage) {
        TestResponse response = new TestResponse();
        response.assertionChange = assertionChange;

        assertRejected(response.build(), expectedMessage);
    }

    private static void assertRejectedWithoutSchemaValidation(String samlResponse, String expectedMessage) {
        SamlSettings settings = settings(Settings.builder().put("validator.security.want_xml_validation", "false").build());
        SamlValidationException e = assertThrows(SamlValidationException.class, () -> validate(samlResponse, REQUEST_ID, settings));
        assertThat(e.getMessage(), containsString(expectedMessage));
    }

    private static SubjectConfirmation subjectConfirmation(Assertion assertion) {
        return assertion.getSubject().getSubjectConfirmations().get(0);
    }

    private static SubjectConfirmationData subjectConfirmationData(Assertion assertion) {
        return subjectConfirmation(assertion).getSubjectConfirmationData();
    }

    private static SamlSettings defaultSettings() {
        return settings(Settings.EMPTY);
    }

    private static SamlSettings settings(Settings authDomainSettings) {
        return settings(authDomainSettings, List.of(idpCertificate), false);
    }

    private static SamlSettings settings(Settings authDomainSettings, List<X509Certificate> idpSigningCertificates, boolean fipsMode) {
        return new SamlSettings(
            IDP_ENTITY_ID,
            "https://idp.example.com/sso",
            "https://idp.example.com/slo",
            idpSigningCertificates,
            SP_ENTITY_ID,
            ACS_URL,
            null,
            null,
            SamlValidatorSettings.fromAuthDomainSettings(authDomainSettings),
            fipsMode
        );
    }

    private static SamlSettings settingsWithSpKey() {
        return settingsWithSpKey(false);
    }

    private static SamlSettings settingsWithSpKey(boolean fipsMode) {
        return settingsWithSpKey(spEncryptionKeyPair.getPrivate(), fipsMode);
    }

    private static SamlSettings settingsWithSpKey(PrivateKey spEncryptionKey, boolean fipsMode) {
        SamlSettings settings = settings(Settings.EMPTY, List.of(idpCertificate), fipsMode);
        return new SamlSettings(
            settings.idpEntityId(),
            settings.idpSingleSignOnServiceUrl(),
            settings.idpSingleLogoutServiceUrl(),
            settings.idpSigningCertificates(),
            settings.spEntityId(),
            settings.assertionConsumerServiceUrl(),
            null,
            spEncryptionKey,
            settings.validator(),
            settings.fipsMode()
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
    static final class TestResponse {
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
        /** Replaces the algorithm URI of the encrypted NameID before the assertion is signed. */
        String declaredNameIdKeyTransportAlgorithm = null;
        Credential signingCredential = idpSigningCredential;
        // Applied before signing, so the signature is valid for the changed element
        Consumer<Assertion> assertionChange = assertion -> {};
        Consumer<Response> responseChange = response -> {};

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

                responseChange.accept(response);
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
            assertionChange.accept(assertion);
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
                EncryptedID encryptedId = encrypter(nameIdKeyTransportAlgorithm).encrypt(nameId);
                if (declaredNameIdKeyTransportAlgorithm != null) {
                    EncryptedKey encryptedKey = encryptedId.getEncryptedData().getKeyInfo().getEncryptedKeys().get(0);
                    encryptedKey.getEncryptionMethod().setAlgorithm(declaredNameIdKeyTransportAlgorithm);
                }
                subject.setEncryptedID(encryptedId);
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
