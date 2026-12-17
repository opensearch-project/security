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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.UUID;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import javax.xml.namespace.QName;

import net.shibboleth.shared.security.impl.SecureRandomIdentifierGenerationStrategy;
import net.shibboleth.shared.xml.SerializeSupport;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.io.MarshallingException;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.AuthnContextClassRef;
import org.opensaml.saml.saml2.core.AuthnContextComparisonTypeEnumeration;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.LogoutRequest;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.NameIDPolicy;
import org.opensaml.saml.saml2.core.RequestedAuthnContext;
import org.opensaml.saml.saml2.core.SessionIndex;
import org.opensaml.security.SecurityException;
import org.opensaml.security.credential.BasicCredential;
import org.opensaml.xmlsec.algorithm.AlgorithmDescriptor;
import org.opensaml.xmlsec.algorithm.AlgorithmSupport;
import org.opensaml.xmlsec.algorithm.SignatureAlgorithm;
import org.opensaml.xmlsec.crypto.XMLSigningUtil;

/**
 * Builds SAML AuthnRequest and LogoutRequest messages for the HTTP-Redirect binding.
 */
final class SamlRequests {

    private static final SecureRandomIdentifierGenerationStrategy ID_GENERATOR = new SecureRandomIdentifierGenerationStrategy();

    /**
     * An AuthnRequest encoded as a redirect to the IdP.
     *
     * @param id the ID of the AuthnRequest; the response must refer to it in InResponseTo
     * @param location the IdP URL with the encoded request
     */
    record AuthnRequestRedirect(String id, String location) {
    }

    private final SamlSettings settings;
    private final String signatureAlgorithm;

    /**
     * @param signatureAlgorithm the URI of the algorithm that signs requests if an SP private key is configured
     */
    SamlRequests(SamlSettings settings, String signatureAlgorithm) {
        this.settings = settings;
        this.signatureAlgorithm = signatureAlgorithm;
    }

    /**
     * Checks that the URI names a signature algorithm OpenSAML knows, so a typo fails at startup and not at the first login.
     */
    static void requireSignatureAlgorithm(String signatureAlgorithm) {
        AlgorithmDescriptor descriptor = AlgorithmSupport.getGlobalAlgorithmRegistry().get(signatureAlgorithm);
        if (!(descriptor instanceof SignatureAlgorithm)) {
            throw new IllegalArgumentException("Unknown signature algorithm " + signatureAlgorithm + " for sp.signature_algorithm.");
        }
    }

    AuthnRequestRedirect authnRequest(boolean forceAuthn) throws SamlRequestException {
        AuthnRequest authnRequest = build(AuthnRequest.DEFAULT_ELEMENT_NAME);
        String id = newId();
        authnRequest.setID(id);
        authnRequest.setVersion(SAMLVersion.VERSION_20);
        authnRequest.setIssueInstant(now());
        if (forceAuthn) {
            authnRequest.setForceAuthn(true);
        }
        authnRequest.setDestination(settings.idpSingleSignOnServiceUrl());
        authnRequest.setProtocolBinding(SAMLConstants.SAML2_POST_BINDING_URI);
        authnRequest.setAssertionConsumerServiceURL(settings.assertionConsumerServiceUrl());
        authnRequest.setIssuer(issuer());

        NameIDPolicy nameIdPolicy = build(NameIDPolicy.DEFAULT_ELEMENT_NAME);
        nameIdPolicy.setFormat(settings.validator().wantNameIdEncrypted() ? NameID.ENCRYPTED : settings.validator().spNameIdFormat());
        nameIdPolicy.setAllowCreate(true);
        authnRequest.setNameIDPolicy(nameIdPolicy);

        if (!settings.validator().requestedAuthnContext().isEmpty()) {
            authnRequest.setRequestedAuthnContext(requestedAuthnContext());
        }

        return new AuthnRequestRedirect(id, redirectLocation(settings.idpSingleSignOnServiceUrl(), authnRequest));
    }

    /**
     * @param nameId the NameID of the logged in user, or null to fall back to the IdP entity ID as java-saml did
     * @param nameIdFormat the format of the NameID, or null
     * @param sessionIndex the session index from the login response, or null
     * @return the IdP single logout URL with the encoded request
     */
    String logoutRequestLocation(String nameId, String nameIdFormat, String sessionIndex) throws SamlRequestException {
        LogoutRequest logoutRequest = build(LogoutRequest.DEFAULT_ELEMENT_NAME);
        logoutRequest.setID(newId());
        logoutRequest.setVersion(SAMLVersion.VERSION_20);
        logoutRequest.setIssueInstant(now());
        logoutRequest.setDestination(settings.idpSingleLogoutServiceUrl());
        logoutRequest.setIssuer(issuer());
        logoutRequest.setNameID(logoutNameId(nameId, nameIdFormat));
        if (sessionIndex != null) {
            SessionIndex sessionIndexElement = build(SessionIndex.DEFAULT_ELEMENT_NAME);
            sessionIndexElement.setValue(sessionIndex);
            logoutRequest.getSessionIndexes().add(sessionIndexElement);
        }
        return redirectLocation(settings.idpSingleLogoutServiceUrl(), logoutRequest);
    }

    private NameID logoutNameId(String nameId, String requestedFormat) {
        NameID nameIdElement = build(NameID.DEFAULT_ELEMENT_NAME);
        String format;
        if (nameId == null) {
            nameIdElement.setValue(settings.idpEntityId());
            format = NameID.ENTITY;
        } else {
            nameIdElement.setValue(nameId);
            String spNameIdFormat = settings.validator().spNameIdFormat();
            boolean spFormatIsSpecified = !SamlValidatorSettings.NAMEID_FORMAT_UNSPECIFIED.equals(spNameIdFormat);
            format = requestedFormat == null && spFormatIsSpecified ? spNameIdFormat : requestedFormat;
        }
        // java-saml omits the unspecified format
        if (format != null && !SamlValidatorSettings.NAMEID_FORMAT_UNSPECIFIED.equals(format)) {
            nameIdElement.setFormat(format);
        }
        return nameIdElement;
    }

    private RequestedAuthnContext requestedAuthnContext() {
        RequestedAuthnContext requestedAuthnContext = build(RequestedAuthnContext.DEFAULT_ELEMENT_NAME);
        requestedAuthnContext.setComparison(comparison(settings.validator().requestedAuthnContextComparison()));
        for (String classRef : settings.validator().requestedAuthnContext()) {
            AuthnContextClassRef classRefElement = build(AuthnContextClassRef.DEFAULT_ELEMENT_NAME);
            classRefElement.setURI(classRef);
            requestedAuthnContext.getAuthnContextClassRefs().add(classRefElement);
        }
        return requestedAuthnContext;
    }

    private static AuthnContextComparisonTypeEnumeration comparison(String value) {
        return switch (value) {
            case "minimum" -> AuthnContextComparisonTypeEnumeration.MINIMUM;
            case "maximum" -> AuthnContextComparisonTypeEnumeration.MAXIMUM;
            case "better" -> AuthnContextComparisonTypeEnumeration.BETTER;
            case "exact" -> AuthnContextComparisonTypeEnumeration.EXACT;
            default -> throw new IllegalArgumentException(
                "Invalid value " + value + " for validator." + SamlValidatorSettings.REQUESTED_AUTHN_CONTEXT_COMPARISON + "."
            );
        };
    }

    private Issuer issuer() {
        Issuer issuer = build(Issuer.DEFAULT_ELEMENT_NAME);
        issuer.setValue(settings.spEntityId());
        return issuer;
    }

    private String newId() {
        String prefix = settings.validator().uniqueIdPrefix();
        // An ID must be an NCName, so it must not start with a digit
        return prefix == null ? ID_GENERATOR.generateIdentifier() : prefix + UUID.randomUUID();
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    private String redirectLocation(String idpUrl, XMLObject message) throws SamlRequestException {
        String queryString = "SAMLRequest=" + urlEncode(deflateAndBase64Encode(toXml(message)));

        PrivateKey spPrivateKey = settings.spPrivateKey();
        if (spPrivateKey != null) {
            queryString += "&SigAlg=" + urlEncode(signatureAlgorithm);
            queryString += "&Signature=" + urlEncode(Base64.getEncoder().encodeToString(sign(queryString, spPrivateKey)));
        }

        String existingQuery = URI.create(idpUrl).getRawQuery();
        String separator = existingQuery == null || existingQuery.isEmpty() ? "?" : "&";
        return idpUrl + separator + queryString;
    }

    private byte[] sign(String queryString, PrivateKey spPrivateKey) throws SamlRequestException {
        BasicCredential credential = new BasicCredential();
        credential.setPrivateKey(spPrivateKey);
        try {
            return XMLSigningUtil.signWithURI(credential, signatureAlgorithm, queryString.getBytes(StandardCharsets.UTF_8));
        } catch (SecurityException e) {
            throw new SamlRequestException("Error while signing SAML request.", e);
        }
    }

    static String deflateAndBase64Encode(String xml) throws SamlRequestException {
        ByteArrayOutputStream deflated = new ByteArrayOutputStream();
        Deflater deflater = new Deflater(Deflater.DEFLATED, true);
        try (DeflaterOutputStream deflaterStream = new DeflaterOutputStream(deflated, deflater)) {
            deflaterStream.write(xml.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new SamlRequestException("Error while deflating SAML request.", e);
        } finally {
            deflater.end();
        }
        return Base64.getEncoder().encodeToString(deflated.toByteArray());
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String toXml(XMLObject message) throws SamlRequestException {
        Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(message);
        if (marshaller == null) {
            throw new SamlRequestException("No marshaller for " + message.getElementQName() + ".", null);
        }
        try {
            return SerializeSupport.nodeToString(marshaller.marshall(message));
        } catch (MarshallingException e) {
            throw new SamlRequestException("Error while serializing SAML request.", e);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends XMLObject> T build(QName elementName) {
        var builder = XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(elementName);
        if (builder == null) {
            throw new IllegalStateException("OpenSAML has no builder for " + elementName + ". OpenSAML may not be initialized.");
        }
        return (T) builder.buildObject(elementName);
    }

    static final class SamlRequestException extends Exception {
        SamlRequestException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
