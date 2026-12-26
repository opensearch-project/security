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

/*
 * Portions of this file (the response checks, their order and their messages) are based on java-saml 2.9.0,
 * https://github.com/SAML-Toolkits/java-saml
 *
 * Copyright (c) 2010-2016 OneLogin, Inc.
 * Licensed under the MIT License. See NOTICE.txt for the full license text.
 */

package org.opensearch.security.auth.http.saml;

import java.io.ByteArrayInputStream;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import javax.xml.XMLConstants;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.Schema;
import javax.xml.validation.Validator;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import net.shibboleth.shared.xml.XMLParserException;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.UnmarshallingException;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.SAMLObject;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.common.xml.SAMLSchemaBuilder;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.EncryptedAssertion;
import org.opensaml.saml.saml2.core.EncryptedElementType;
import org.opensaml.saml.saml2.core.EncryptedID;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.saml.saml2.encryption.Decrypter;
import org.opensaml.saml.saml2.encryption.EncryptedElementTypeEncryptedKeyResolver;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.credential.BasicCredential;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.DecryptionConfiguration;
import org.opensaml.xmlsec.SecurityConfigurationSupport;
import org.opensaml.xmlsec.SignatureValidationConfiguration;
import org.opensaml.xmlsec.algorithm.AlgorithmSupport;
import org.opensaml.xmlsec.encryption.EncryptedData;
import org.opensaml.xmlsec.encryption.EncryptedKey;
import org.opensaml.xmlsec.encryption.EncryptionMethod;
import org.opensaml.xmlsec.encryption.support.ChainingEncryptedKeyResolver;
import org.opensaml.xmlsec.encryption.support.DecryptionException;
import org.opensaml.xmlsec.encryption.support.EncryptionConstants;
import org.opensaml.xmlsec.encryption.support.InlineEncryptedKeyResolver;
import org.opensaml.xmlsec.encryption.support.SimpleRetrievalMethodEncryptedKeyResolver;
import org.opensaml.xmlsec.keyinfo.impl.StaticKeyInfoCredentialResolver;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.opensaml.xmlsec.signature.support.SignatureValidator;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * Validates a SAML response and extracts the authenticated user from it.
 * <p>
 * The checks and their order follow {@code com.onelogin.saml2.authn.SamlResponse#isValid} from java-saml 2.9.0, which this
 * class replaces. Cryptographic work (decryption, signature validation, XML signature profile checks) is done by OpenSAML.
 */
final class SamlResponseValidator {

    private static final Logger log = LogManager.getLogger(SamlResponseValidator.class);

    /** java-saml allowed this much clock skew for every time check and offered no setting for it. */
    static final Duration ALLOWED_CLOCK_SKEW = Duration.ofSeconds(180);

    /** java-saml logged these and rejected them only with {@code security.reject_deprecated_alg}. */
    private static final Set<String> DEPRECATED_SIGNATURE_ALGORITHMS = Set.of(
        SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1,
        SignatureConstants.ALGO_ID_SIGNATURE_DSA_SHA1
    );

    private static volatile Schema samlSchema;

    /**
     * The result of a successful validation.
     *
     * @param nameId the NameID of the subject, or null if the assertion has none and {@code security.want_nameid} is false
     * @param nameIdFormat the format of the NameID, or null
     * @param sessionIndex the SessionIndex of the first AuthnStatement that has one, or null
     * @param sessionNotOnOrAfter the SessionNotOnOrAfter of the first AuthnStatement that has one, or null
     * @param attributes the attribute values by attribute name, in document order
     */
    record ValidatedResponse(String nameId, String nameIdFormat, String sessionIndex, Instant sessionNotOnOrAfter, Map<
        String,
        List<String>> attributes) {
    }

    static final class SamlValidationException extends Exception {
        SamlValidationException(String message) {
            super(message);
        }

        SamlValidationException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private final SamlSettings settings;
    private final SamlValidatorSettings options;
    private final Clock clock;

    SamlResponseValidator(SamlSettings settings, Clock clock) {
        this.settings = settings;
        this.options = settings.validator();
        this.clock = clock;
    }

    /**
     * @param samlResponseBase64 the SAMLResponse form parameter as received by OpenSearch Dashboards
     * @param requestId the ID of the AuthnRequest this response answers, or null for an IdP-initiated login
     * @param currentUrl the assertion consumer service URL the response was sent to
     */
    ValidatedResponse validate(String samlResponseBase64, String requestId, String currentUrl) throws SamlValidationException {
        // OpenSAML finds its signature validation provider with a ServiceLoader on the thread context class loader. On request
        // threads that is not the class loader of this plugin, so the provider would not be found.
        Thread thread = Thread.currentThread();
        ClassLoader originalClassLoader = thread.getContextClassLoader();
        thread.setContextClassLoader(SamlResponseValidator.class.getClassLoader());
        try {
            return validateWithPluginClassLoader(samlResponseBase64, requestId, currentUrl);
        } finally {
            thread.setContextClassLoader(originalClassLoader);
        }
    }

    private ValidatedResponse validateWithPluginClassLoader(String samlResponseBase64, String requestId, String currentUrl)
        throws SamlValidationException {
        if (currentUrl == null || currentUrl.isEmpty()) {
            throw new SamlValidationException("The URL of the current host was not established.");
        }

        Document document = parse(samlResponseBase64);
        Element root = document.getDocumentElement();
        if (!SAMLConstants.SAML20P_NS.equals(root.getNamespaceURI()) || !"Response".equals(root.getLocalName())) {
            throw new SamlValidationException("The SAML message is not a Response.");
        }
        Response response = (Response) unmarshall(root);

        if (!"2.0".equals(root.getAttribute("Version"))) {
            throw new SamlValidationException("Unsupported SAML Version on Response.");
        }
        if (!root.hasAttribute("ID")) {
            throw new SamlValidationException("Missing ID attribute on SAML Response.");
        }
        checkStatus(response);

        Decrypter decrypter = settings.spDecryptionKey() == null ? null : newDecrypter();
        boolean encrypted = !response.getEncryptedAssertions().isEmpty();
        Assertion assertion = singleAssertion(document, response, decrypter);

        SignedElements signedElements = processSignedElements(root, assertion);

        if (options.strict()) {
            validateStrict(document, root, response, assertion, encrypted, requestId, currentUrl, signedElements);
        }

        if (!signedElements.responseSigned() && !signedElements.assertionSigned()) {
            throw new SamlValidationException("No Signature found. SAML Response rejected.");
        }
        if (signedElements.responseSigned()) {
            validateSignature(response.getSignature(), "Response");
        }
        if (signedElements.assertionSigned()) {
            validateSignature(assertion.getSignature(), "Assertion");
        }

        NameID nameId = nameId(assertion, decrypter);
        return new ValidatedResponse(
            nameIdValue(nameId),
            nameId == null ? null : nameId.getFormat(),
            sessionIndex(assertion),
            sessionNotOnOrAfter(assertion),
            attributes(assertion)
        );
    }

    private Document parse(String samlResponseBase64) throws SamlValidationException {
        byte[] xml;
        try {
            xml = Base64.getMimeDecoder().decode(samlResponseBase64);
        } catch (IllegalArgumentException e) {
            throw new SamlValidationException("SAML Response could not be base64 decoded.", e);
        }
        try {
            // The parser pool of OpenSAML rejects DOCTYPE declarations, which rules out XXE and entity expansion.
            return XMLObjectProviderRegistrySupport.getParserPool().parse(new ByteArrayInputStream(xml));
        } catch (XMLParserException e) {
            throw new SamlValidationException("SAML Response could not be processed.", e);
        }
    }

    private static XMLObject unmarshall(Element element) throws SamlValidationException {
        try {
            return XMLObjectSupport.getUnmarshaller(element).unmarshall(element);
        } catch (UnmarshallingException | RuntimeException e) {
            throw new SamlValidationException("SAML Response could not be processed.", e);
        }
    }

    private static void checkStatus(Response response) throws SamlValidationException {
        Status status = response.getStatus();
        if (status == null) {
            throw new SamlValidationException("Missing Status on response.");
        }
        StatusCode statusCode = status.getStatusCode();
        if (statusCode == null || statusCode.getValue() == null) {
            throw new SamlValidationException("Missing Status Code on response.");
        }
        if (!StatusCode.SUCCESS.equals(statusCode.getValue())) {
            String message = "The status code of the Response was not Success, was " + statusCode.getValue();
            if (status.getStatusMessage() != null && status.getStatusMessage().getValue() != null) {
                message += " -> " + status.getStatusMessage().getValue();
            }
            throw new SamlValidationException(message + ".");
        }
    }

    /**
     * Returns the only assertion of the response, decrypted if it is encrypted. Like java-saml, the document must contain
     * exactly one Assertion or EncryptedAssertion element anywhere, and a decrypted assertion must not contain another one.
     */
    private Assertion singleAssertion(Document document, Response response, Decrypter decrypter) throws SamlValidationException {
        int assertionElements = document.getElementsByTagNameNS(SAMLConstants.SAML20_NS, "Assertion").getLength();
        int encryptedAssertionElements = document.getElementsByTagNameNS(SAMLConstants.SAML20_NS, "EncryptedAssertion").getLength();
        if (assertionElements + encryptedAssertionElements != 1) {
            throw new SamlValidationException("SAML Response must contain 1 Assertion.");
        }

        if (response.getEncryptedAssertions().size() == 1) {
            if (decrypter == null) {
                throw new SamlValidationException(
                    "No private key to decrypt the assertion is configured. Set " + SamlSpKeys.ENCRYPTION_PRIVATE_KEY + "."
                );
            }
            EncryptedAssertion encryptedAssertion = response.getEncryptedAssertions().get(0);
            Assertion assertion;
            try {
                requireAcceptedEncryptionAlgorithms(encryptedAssertion, "assertion");
                assertion = decrypter.decrypt(encryptedAssertion);
            } catch (DecryptionException e) {
                throw new SamlValidationException("The assertion of the SAML Response could not be decrypted: " + e.getMessage() + ".", e);
            }
            if (assertion.getDOM().getOwnerDocument().getElementsByTagNameNS(SAMLConstants.SAML20_NS, "Assertion").getLength() != 1) {
                throw new SamlValidationException("SAML Response must contain 1 Assertion.");
            }
            return assertion;
        }
        if (response.getAssertions().size() == 1) {
            return response.getAssertions().get(0);
        }
        throw new SamlValidationException("SAML Response must contain 1 Assertion.");
    }

    /**
     * OpenSAML's exclusions. OpenSAML excludes RSA-1_5 key transport, java-saml accepted it, so outside FIPS mode it stays
     * accepted to keep existing IdP setups working; whether to keep it after the next major release is an open question.
     * FIPS mode does not allow RSA-1_5.
     */
    private Collection<String> excludedDecryptionAlgorithms() {
        Collection<String> excludedAlgorithms = new HashSet<>(
            SecurityConfigurationSupport.getGlobalDecryptionConfiguration().getExcludedAlgorithms()
        );
        if (!settings.fipsMode()) {
            excludedAlgorithms.remove(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15);
        }
        return excludedAlgorithms;
    }

    /**
     * OpenSAML's Decrypter refuses excluded algorithms as well, but reports a refused key decryption only as "Failed to
     * decrypt EncryptedData". Checking first names the algorithm, so an admin can tell an IdP setting from a broken key.
     */
    private void requireAcceptedEncryptionAlgorithms(EncryptedElementType encryptedElement, String content) throws SamlValidationException {
        Collection<String> excludedAlgorithms = excludedDecryptionAlgorithms();
        EncryptedData encryptedData = encryptedElement.getEncryptedData();
        List<EncryptionMethod> encryptionMethods = new ArrayList<>();
        if (encryptedData != null) {
            encryptionMethods.add(encryptedData.getEncryptionMethod());
            if (encryptedData.getKeyInfo() != null) {
                for (EncryptedKey encryptedKey : encryptedData.getKeyInfo().getEncryptedKeys()) {
                    encryptionMethods.add(encryptedKey.getEncryptionMethod());
                }
            }
        }
        for (EncryptedKey encryptedKey : encryptedElement.getEncryptedKeys()) {
            encryptionMethods.add(encryptedKey.getEncryptionMethod());
        }
        for (EncryptionMethod encryptionMethod : encryptionMethods) {
            String algorithm = encryptionMethod == null ? null : encryptionMethod.getAlgorithm();
            if (algorithm != null && excludedAlgorithms.contains(algorithm)) {
                throw new SamlValidationException("The " + content + " is encrypted with " + algorithm + ", which is not accepted.");
            }
        }
    }

    private Decrypter newDecrypter() {
        BasicCredential decryptionCredential = new BasicCredential();
        decryptionCredential.setPrivateKey(settings.spDecryptionKey());

        DecryptionConfiguration defaults = SecurityConfigurationSupport.getGlobalDecryptionConfiguration();
        Collection<String> excludedAlgorithms = excludedDecryptionAlgorithms();

        Decrypter decrypter = new Decrypter(
            null,
            new StaticKeyInfoCredentialResolver(decryptionCredential),
            new ChainingEncryptedKeyResolver(
                List.of(
                    new InlineEncryptedKeyResolver(),
                    new EncryptedElementTypeEncryptedKeyResolver(),
                    new SimpleRetrievalMethodEncryptedKeyResolver()
                )
            ),
            defaults.getIncludedAlgorithms(),
            excludedAlgorithms
        );
        // A decrypted assertion keeps its own document, so its signature can still be validated
        decrypter.setRootInNewDocument(true);
        return decrypter;
    }

    private record SignedElements(boolean responseSigned, boolean assertionSigned) {
    }

    /**
     * Applies java-saml's rules for signatures: only the Response and the Assertion may be signed, at most once each, and
     * every signature must have exactly one Reference to the ID of the element it signs.
     */
    private static SignedElements processSignedElements(Element root, Assertion assertion) throws SamlValidationException {
        List<Element> signatures = new ArrayList<>();
        signatures.addAll(elements(root.getElementsByTagNameNS(SignatureConstants.XMLSIG_NS, "Signature")));
        Element assertionElement = assertion.getDOM();
        if (assertionElement.getOwnerDocument() != root.getOwnerDocument()) {
            signatures.addAll(elements(assertionElement.getElementsByTagNameNS(SignatureConstants.XMLSIG_NS, "Signature")));
        }

        Set<String> signedIds = new HashSet<>();
        Set<String> referencedIds = new HashSet<>();
        int responseSignatures = 0;
        int assertionSignatures = 0;
        for (Element signature : signatures) {
            Node parent = signature.getParentNode();
            boolean signsResponse = parent == root;
            boolean signsAssertion = parent == assertionElement;
            if (!signsResponse && !signsAssertion) {
                throw new SamlValidationException(
                    "Invalid Signature Element {" + parent.getNamespaceURI() + "}" + parent.getLocalName() + " SAML Response rejected."
                );
            }

            String id = ((Element) parent).getAttribute("ID");
            if (id.isEmpty()) {
                throw new SamlValidationException("Signed Element must contain an ID. SAML Response rejected.");
            }
            if (!signedIds.add(id)) {
                throw new SamlValidationException("Duplicated ID. SAML Response rejected.");
            }

            List<Element> references = new ArrayList<>();
            for (Element signedInfo : childElements(signature, SignatureConstants.XMLSIG_NS, "SignedInfo")) {
                references.addAll(childElements(signedInfo, SignatureConstants.XMLSIG_NS, "Reference"));
            }
            if (references.size() != 1) {
                throw new SamlValidationException("Unexpected number of Reference nodes found for signature. SAML Response rejected.");
            }
            String uri = references.get(0).getAttribute("URI");
            if (!uri.isEmpty()) {
                String referencedId = uri.startsWith("#") ? uri.substring(1) : uri;
                if (!referencedId.equals(id)) {
                    throw new SamlValidationException("Found an invalid Signed Element. SAML Response rejected.");
                }
                if (!referencedIds.add(referencedId)) {
                    throw new SamlValidationException("Duplicated Reference URI. SAML Response rejected.");
                }
            }

            if (signsResponse) {
                responseSignatures++;
            } else {
                assertionSignatures++;
            }
        }

        if (responseSignatures > 1 || assertionSignatures > 1) {
            throw new SamlValidationException("Found an unexpected Signature Element. SAML Response rejected.");
        }
        return new SignedElements(responseSignatures == 1, assertionSignatures == 1);
    }

    private void validateStrict(
        Document document,
        Element root,
        Response response,
        Assertion assertion,
        boolean encrypted,
        String requestId,
        String currentUrl,
        SignedElements signedElements
    ) throws SamlValidationException {
        if (options.wantXmlValidation()) {
            validateSchema(document.getDocumentElement(), "Invalid SAML Response. Not match the saml-schema-protocol-2.0.xsd.");
            if (encrypted) {
                validateSchema(assertion.getDOM(), "Invalid decrypted SAML Response. Not match the saml-schema-protocol-2.0.xsd.");
            }
        }

        String responseInResponseTo = root.hasAttribute("InResponseTo") ? root.getAttribute("InResponseTo") : null;
        if (requestId == null && responseInResponseTo != null && options.rejectUnsolicitedResponsesWithInResponseTo()) {
            throw new SamlValidationException(
                "The Response has an InResponseTo attribute: " + responseInResponseTo + " while no InResponseTo was expected."
            );
        }
        if (requestId != null && !Objects.equals(responseInResponseTo, requestId)) {
            throw new SamlValidationException(
                "The InResponseTo of the Response: "
                    + responseInResponseTo
                    + ", does not match the ID of the AuthNRequest sent by the SP: "
                    + requestId
                    + "."
            );
        }

        if (!"2.0".equals(assertion.getDOM().getAttribute("Version"))) {
            throw new SamlValidationException("Unsupported SAML Version on Assertion.");
        }
        if (!encrypted && options.wantAssertionsEncrypted()) {
            throw new SamlValidationException("The assertion of the Response is not encrypted and the SP requires it.");
        }
        if (options.wantNameIdEncrypted()) {
            Subject subject = assertion.getSubject();
            EncryptedID encryptedId = subject == null ? null : subject.getEncryptedID();
            if (encryptedId == null || encryptedId.getEncryptedData() == null) {
                throw new SamlValidationException("The NameID of the Response is not encrypted and the SP requires it.");
            }
        }

        if (childElements(assertion.getDOM(), SAMLConstants.SAML20_NS, "Conditions").size() != 1) {
            throw new SamlValidationException("The Assertion must include a Conditions element.");
        }
        validateConditionTimestamps(assertion.getConditions());

        if (childElements(assertion.getDOM(), SAMLConstants.SAML20_NS, "AuthnStatement").size() != 1) {
            throw new SamlValidationException("The Assertion must include an AuthnStatement element.");
        }
        for (AttributeStatement attributeStatement : assertion.getAttributeStatements()) {
            if (!attributeStatement.getEncryptedAttributes().isEmpty()) {
                throw new SamlValidationException("There is an EncryptedAttribute in the Response and this SP does not support them.");
            }
        }

        validateDestination(root, currentUrl);
        validateAudiences(assertion.getConditions());
        validateIssuers(root, assertion);
        validateSessionExpiration(assertion);
        validateSubjectConfirmation(assertion, responseInResponseTo, currentUrl);

        if (options.wantAssertionsSigned() && !signedElements.assertionSigned()) {
            throw new SamlValidationException("The Assertion of the Response is not signed and the SP requires it.");
        }
        if (options.wantMessagesSigned() && !signedElements.responseSigned()) {
            throw new SamlValidationException("The Message of the Response is not signed and the SP requires it.");
        }
    }

    private static void validateSchema(Element element, String message) throws SamlValidationException {
        try {
            Validator validator = samlSchema().newValidator();
            validator.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            validator.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            validator.validate(new DOMSource(element));
        } catch (Exception e) {
            log.warn("Errors found when validating SAML response with schema: {}.", e.getMessage());
            throw new SamlValidationException(message, e);
        }
    }

    private static Schema samlSchema() throws SAXException {
        Schema schema = samlSchema;
        if (schema == null) {
            synchronized (SamlResponseValidator.class) {
                schema = samlSchema;
                if (schema == null) {
                    schema = new SAMLSchemaBuilder(SAMLSchemaBuilder.SAML1Version.SAML_11).getSAMLSchema();
                    samlSchema = schema;
                }
            }
        }
        return schema;
    }

    /**
     * java-saml only checked the Conditions of unencrypted assertions here; the Conditions of a decrypted assertion are
     * checked as well.
     */
    private void validateConditionTimestamps(Conditions conditions) throws SamlValidationException {
        Instant now = clock.instant();
        Instant notOnOrAfter = conditions.getNotOnOrAfter();
        if (notOnOrAfter != null && isExpired(notOnOrAfter, now)) {
            throw new SamlValidationException("Could not validate timestamp: expired. Check system clock.");
        }
        Instant notBefore = conditions.getNotBefore();
        if (notBefore != null && isNotYetValid(notBefore, now)) {
            throw new SamlValidationException("Could not validate timestamp: not yet valid. Check system clock.");
        }
    }

    private static boolean isExpired(Instant notOnOrAfter, Instant now) {
        Instant latest = notOnOrAfter.plus(ALLOWED_CLOCK_SKEW);
        return latest.isBefore(now) || latest.equals(now);
    }

    private static boolean isNotYetValid(Instant notBefore, Instant now) {
        return notBefore.minus(ALLOWED_CLOCK_SKEW).isAfter(now);
    }

    private static void validateDestination(Element root, String currentUrl) throws SamlValidationException {
        if (!root.hasAttribute("Destination")) {
            return;
        }
        String destination = root.getAttribute("Destination");
        if (destination.isEmpty()) {
            throw new SamlValidationException("The response has an empty Destination value.");
        }
        if (!destination.equals(currentUrl)) {
            throw new SamlValidationException("The response was received at " + currentUrl + " instead of " + destination + ".");
        }
    }

    private void validateAudiences(Conditions conditions) throws SamlValidationException {
        List<String> audiences = new ArrayList<>();
        for (AudienceRestriction audienceRestriction : conditions.getAudienceRestrictions()) {
            for (Audience audience : audienceRestriction.getAudiences()) {
                String value = audience.getURI() == null ? "" : audience.getURI().trim();
                if (!value.isEmpty()) {
                    audiences.add(value);
                }
            }
        }
        if (!audiences.isEmpty() && !audiences.contains(settings.spEntityId())) {
            throw new SamlValidationException(settings.spEntityId() + " is not a valid audience for this Response.");
        }
    }

    private void validateIssuers(Element root, Assertion assertion) throws SamlValidationException {
        List<Element> responseIssuers = childElements(root, SAMLConstants.SAML20_NS, "Issuer");
        if (responseIssuers.size() > 1) {
            throw new SamlValidationException("Issuer of the Response is multiple.");
        }
        List<Element> assertionIssuers = childElements(assertion.getDOM(), SAMLConstants.SAML20_NS, "Issuer");
        if (assertionIssuers.size() != 1) {
            throw new SamlValidationException("Issuer of the Assertion not found or multiple.");
        }

        List<Element> issuers = new ArrayList<>(responseIssuers);
        issuers.addAll(assertionIssuers);
        for (Element issuerElement : issuers) {
            String issuer = issuerElement.getTextContent();
            if (issuer != null && options.trimNameIds()) {
                issuer = issuer.trim();
            }
            if (issuer == null || issuer.isEmpty() || !issuer.equals(settings.idpEntityId())) {
                throw new SamlValidationException(
                    "Invalid issuer in the Assertion/Response. Was '" + issuer + "', but expected '" + settings.idpEntityId() + "'."
                );
            }
        }
    }

    private void validateSessionExpiration(Assertion assertion) throws SamlValidationException {
        Instant sessionNotOnOrAfter = sessionNotOnOrAfter(assertion);
        if (sessionNotOnOrAfter != null && isExpired(sessionNotOnOrAfter, clock.instant())) {
            throw new SamlValidationException(
                "The attributes have expired, based on the SessionNotOnOrAfter of the AttributeStatement of this Response."
            );
        }
    }

    /**
     * At least one bearer SubjectConfirmation must be valid for this SP, this request and the current time.
     */
    private void validateSubjectConfirmation(Assertion assertion, String responseInResponseTo, String currentUrl)
        throws SamlValidationException {
        List<String> issues = new ArrayList<>();
        Subject subject = assertion.getSubject();
        List<SubjectConfirmation> subjectConfirmations = subject == null ? List.of() : subject.getSubjectConfirmations();
        Instant now = clock.instant();

        for (int index = 0; index < subjectConfirmations.size(); index++) {
            SubjectConfirmation subjectConfirmation = subjectConfirmations.get(index);
            if (subjectConfirmation.getMethod() != null && !SubjectConfirmation.METHOD_BEARER.equals(subjectConfirmation.getMethod())) {
                continue;
            }
            SubjectConfirmationData data = subjectConfirmation.getSubjectConfirmationData();
            if (data == null) {
                continue;
            }
            String issue = subjectConfirmationIssue(data, responseInResponseTo, currentUrl, now);
            if (issue == null) {
                return;
            }
            issues.add("SubjectConfirmation #" + (index + 1) + ": " + issue);
        }
        throw new SamlValidationException("A valid SubjectConfirmation was not found on this Response: " + issues + ".");
    }

    private static String subjectConfirmationIssue(
        SubjectConfirmationData data,
        String responseInResponseTo,
        String currentUrl,
        Instant now
    ) {
        if (data.getRecipient() == null) {
            return "SubjectConfirmationData doesn't contain a Recipient";
        }
        if (!data.getRecipient().equals(currentUrl)) {
            return "SubjectConfirmationData doesn't match a valid Recipient";
        }
        String inResponseTo = data.getInResponseTo();
        boolean inResponseToMissing = inResponseTo == null && responseInResponseTo != null;
        boolean inResponseToDifferent = inResponseTo != null && !inResponseTo.equals(responseInResponseTo);
        if (inResponseToMissing || inResponseToDifferent) {
            return "SubjectConfirmationData has an invalid InResponseTo value";
        }
        if (data.getNotOnOrAfter() == null) {
            return "SubjectConfirmationData doesn't contain a NotOnOrAfter attribute";
        }
        if (isExpired(data.getNotOnOrAfter(), now)) {
            return "SubjectConfirmationData is no longer valid";
        }
        if (data.getNotBefore() != null && isNotYetValid(data.getNotBefore(), now)) {
            return "SubjectConfirmationData is not yet valid";
        }
        return null;
    }

    private void validateSignature(Signature signature, String signedElement) throws SamlValidationException {
        String algorithm = signature.getSignatureAlgorithm();
        SignatureValidationConfiguration configuration = SecurityConfigurationSupport.getGlobalSignatureValidationConfiguration();
        if (!AlgorithmSupport.validateAlgorithmURI(
            algorithm,
            configuration.getIncludedAlgorithms(),
            configuration.getExcludedAlgorithms()
        )) {
            throw new SamlValidationException(algorithm + " is not a valid supported algorithm.");
        }
        if (DEPRECATED_SIGNATURE_ALGORITHMS.contains(algorithm)) {
            if (options.rejectDeprecatedAlgorithm()) {
                throw new SamlValidationException("Found a deprecated algorithm " + algorithm + " related to the Signature element.");
            }
            log.info(
                "Found a deprecated algorithm {} related to the Signature element, consider requesting a more robust algorithm.",
                algorithm
            );
        }

        try {
            new SAMLSignatureProfileValidator().validate(signature);
        } catch (SignatureException e) {
            throw new SamlValidationException("The signature of the " + signedElement + " does not meet the SAML signature profile.", e);
        }

        for (X509Certificate certificate : settings.idpSigningCertificates()) {
            try {
                SignatureValidator.validate(signature, new BasicX509Credential(certificate));
                return;
            } catch (SignatureException e) {
                log.debug(
                    "Signature of the {} does not match IdP certificate {}.",
                    signedElement,
                    certificate.getSubjectX500Principal(),
                    e
                );
            }
        }
        throw new SamlValidationException("Signature validation failed. SAML Response rejected.");
    }

    private NameID nameId(Assertion assertion, Decrypter decrypter) throws SamlValidationException {
        Subject subject = assertion.getSubject();
        NameID nameId = null;
        if (subject != null && subject.getEncryptedID() != null) {
            if (decrypter == null) {
                throw new SamlValidationException(
                    "No private key to decrypt the NameID is configured. Set " + SamlSpKeys.ENCRYPTION_PRIVATE_KEY + "."
                );
            }
            SAMLObject decrypted;
            try {
                requireAcceptedEncryptionAlgorithms(subject.getEncryptedID(), "NameID");
                decrypted = decrypter.decrypt(subject.getEncryptedID());
            } catch (DecryptionException e) {
                throw new SamlValidationException("Not able to decrypt the EncryptedID and get a NameID.", e);
            }
            if (!(decrypted instanceof NameID decryptedNameId)) {
                throw new SamlValidationException("Not able to decrypt the EncryptedID and get a NameID.");
            }
            nameId = decryptedNameId;
        } else if (subject != null) {
            nameId = subject.getNameID();
        }

        if (nameId == null) {
            if (options.wantNameId()) {
                throw new SamlValidationException("No name id found in Document.");
            }
            return null;
        }

        String spNameQualifier = nameId.getSPNameQualifier();
        if (spNameQualifier != null && options.strict() && !spNameQualifier.equals(settings.spEntityId())) {
            throw new SamlValidationException("The SPNameQualifier value mismatch the SP entityID value.");
        }
        if (options.strict() && (nameIdValue(nameId) == null || nameIdValue(nameId).isEmpty())) {
            throw new SamlValidationException("An empty NameID value found.");
        }
        return nameId;
    }

    private String nameIdValue(NameID nameId) {
        if (nameId == null) {
            return null;
        }
        String value = nameId.getValue();
        return value != null && options.trimNameIds() ? value.trim() : value;
    }

    private static String sessionIndex(Assertion assertion) {
        for (AuthnStatement authnStatement : assertion.getAuthnStatements()) {
            if (authnStatement.getSessionIndex() != null) {
                return authnStatement.getSessionIndex();
            }
        }
        return null;
    }

    private static Instant sessionNotOnOrAfter(Assertion assertion) {
        for (AuthnStatement authnStatement : assertion.getAuthnStatements()) {
            if (authnStatement.getSessionNotOnOrAfter() != null) {
                return authnStatement.getSessionNotOnOrAfter();
            }
        }
        return null;
    }

    private Map<String, List<String>> attributes(Assertion assertion) throws SamlValidationException {
        Map<String, List<String>> attributes = new LinkedHashMap<>();
        for (AttributeStatement attributeStatement : assertion.getAttributeStatements()) {
            for (Attribute attribute : attributeStatement.getAttributes()) {
                String name = attribute.getName();
                List<String> values = attributes.get(name);
                if (values != null && !options.allowDuplicatedAttributeName()) {
                    throw new SamlValidationException("Found an Attribute element with duplicated Name.");
                }
                if (values == null) {
                    values = new ArrayList<>();
                    attributes.put(name, values);
                }
                for (XMLObject attributeValue : attribute.getAttributeValues()) {
                    String value = attributeValue.getDOM() == null ? null : attributeValue.getDOM().getTextContent();
                    if (value != null && options.trimAttributeValues()) {
                        value = value.trim();
                    }
                    values.add(value);
                }
            }
        }
        return attributes;
    }

    private static List<Element> elements(NodeList nodes) {
        List<Element> elements = new ArrayList<>(nodes.getLength());
        for (int i = 0; i < nodes.getLength(); i++) {
            elements.add((Element) nodes.item(i));
        }
        return elements;
    }

    private static List<Element> childElements(Element parent, String namespace, String localName) {
        List<Element> children = new ArrayList<>();
        for (Node child = parent.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child instanceof Element element
                && namespace.equals(element.getNamespaceURI())
                && localName.equals(element.getLocalName())) {
                children.add(element);
            }
        }
        return children;
    }
}
