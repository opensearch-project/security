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
 * @param spSigningKey the key that signs requests, or null if requests are not signed
 * @param spDecryptionKey the key that decrypts assertions and NameIDs, or null if encrypted content cannot be accepted
 * @param validator the settings from the {@code validator} section
 * @param fipsMode whether the node runs in FIPS mode
 */
record SamlSettings( //
    String idpEntityId, //
    String idpSingleSignOnServiceUrl, //
    @Nullable String idpSingleLogoutServiceUrl, //
    List<X509Certificate> idpSigningCertificates, //
    String spEntityId, //
    String assertionConsumerServiceUrl, //
    @Nullable PrivateKey spSigningKey, //
    @Nullable PrivateKey spDecryptionKey, //
    SamlValidatorSettings validator, //
    boolean fipsMode //
) {

    SamlSettings {
        idpSigningCertificates = List.copyOf(idpSigningCertificates);
    }

    /**
     * Leaves out the private keys, so the settings can be logged.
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
            + ", spSigningKey="
            + (spSigningKey == null ? "none" : spSigningKey.getAlgorithm())
            + ", spDecryptionKey="
            + (spDecryptionKey == null ? "none" : spDecryptionKey.getAlgorithm())
            + ", validator="
            + validator
            + ", fipsMode="
            + fipsMode
            + "]";
    }
}
