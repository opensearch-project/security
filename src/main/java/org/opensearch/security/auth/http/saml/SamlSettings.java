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

import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;

import org.opensearch.common.Nullable;

/**
 * The settings of one SAML auth domain, combined from the IdP metadata and the plugin settings.
 *
 * @param idpEntityId the entity ID of the IdP
 * @param idpSingleSignOnServiceUrl the HTTP-Redirect single sign-on endpoint of the IdP
 * @param idpSingleLogoutServiceUrl the HTTP-Redirect single logout endpoint of the IdP, or null if the IdP has none
 * @param idpSigningCertificates the certificates the IdP signs responses and assertions with
 * @param spEntityId the entity ID of this service provider
 * @param assertionConsumerServiceUrl the URL OpenSearch Dashboards receives SAML responses at
 * @param spPrivateKey the key that signs requests and decrypts assertions, or null if none is configured
 * @param validator the settings from the {@code validator} section
 */
record SamlSettings( //
    String idpEntityId, //
    String idpSingleSignOnServiceUrl, //
    @Nullable String idpSingleLogoutServiceUrl, //
    List<X509Certificate> idpSigningCertificates, //
    String spEntityId, //
    String assertionConsumerServiceUrl, //
    @Nullable PrivateKey spPrivateKey, //
    SamlValidatorSettings validator //
) {

    SamlSettings {
        idpSigningCertificates = List.copyOf(idpSigningCertificates);
    }

    /**
     * Leaves out the private key, so the settings can be logged.
     */
    @Override
    public String toString() {
        return "SamlSettings[idpEntityId="
            + idpEntityId
            + ", idpSingleSignOnServiceUrl="
            + idpSingleSignOnServiceUrl
            + ", idpSingleLogoutServiceUrl="
            + idpSingleLogoutServiceUrl
            + ", idpSigningCertificates="
            + idpSigningCertificates.size()
            + ", spEntityId="
            + spEntityId
            + ", assertionConsumerServiceUrl="
            + assertionConsumerServiceUrl
            + ", spPrivateKey="
            + (spPrivateKey == null ? "none" : spPrivateKey.getAlgorithm())
            + ", validator="
            + validator
            + "]";
    }
}
