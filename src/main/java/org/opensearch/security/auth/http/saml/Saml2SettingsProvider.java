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
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.http.jwt.keybyoidc.AuthenticatorUnavailableException;
import org.opensearch.security.support.PemKeyReader;

import net.shibboleth.shared.resolver.CriteriaSet;
import net.shibboleth.shared.resolver.ResolverException;
import org.opensaml.core.criterion.EntityIdCriterion;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.metadata.resolver.RefreshableMetadataResolver;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.saml2.metadata.IDPSSODescriptor;
import org.opensaml.saml.saml2.metadata.KeyDescriptor;
import org.opensaml.saml.saml2.metadata.SingleLogoutService;
import org.opensaml.saml.saml2.metadata.SingleSignOnService;
import org.opensaml.security.credential.UsageType;
import org.opensaml.xmlsec.signature.X509Data;

public class Saml2SettingsProvider {
    protected final static Logger log = LogManager.getLogger(Saml2SettingsProvider.class);

    private final Settings opensearchSettings;
    private final MetadataResolver metadataResolver;
    private final String idpEntityId;
    private final PrivateKey spSignaturePrivateKey;
    private final SamlValidatorSettings validatorSettings;
    private SamlSettings cachedSamlSettings;
    private Instant metadataUpdateTime;

    Saml2SettingsProvider(Settings opensearchSettings, MetadataResolver metadataResolver, PrivateKey spSignaturePrivateKey) {
        this.opensearchSettings = opensearchSettings;
        this.metadataResolver = metadataResolver;
        this.idpEntityId = opensearchSettings.get("idp.entity_id");
        this.spSignaturePrivateKey = spSignaturePrivateKey;
        this.validatorSettings = SamlValidatorSettings.fromAuthDomainSettings(opensearchSettings);
    }

    SamlSettings get() throws SamlConfigException {
        try {
            EntityDescriptor entityDescriptor = this.metadataResolver.resolveSingle(
                new CriteriaSet(new EntityIdCriterion(this.idpEntityId))
            );

            if (entityDescriptor == null) {
                throw new SamlConfigException("Could not find entity descriptor for " + this.idpEntityId);
            }

            IDPSSODescriptor idpSsoDescriptor = entityDescriptor.getIDPSSODescriptor("urn:oasis:names:tc:SAML:2.0:protocol");

            if (idpSsoDescriptor == null) {
                throw new SamlConfigException(
                    "Could not find IDPSSODescriptor supporting SAML 2.0 in "
                        + this.idpEntityId
                        + "; role descriptors: "
                        + entityDescriptor.getRoleDescriptors()
                );
            }

            SingleSignOnService singleSignOnService = this.findSingleSignOnService(
                idpSsoDescriptor,
                SAMLConstants.SAML2_REDIRECT_BINDING_URI
            );
            SingleLogoutService singleLogoutService = this.findSingleLogoutService(
                idpSsoDescriptor,
                SAMLConstants.SAML2_REDIRECT_BINDING_URI
            );

            if (singleLogoutService == null) {
                log.warn(
                    "The IdP does not provide a Single Logout Service. In order to ensure that users have to re-enter their password after logging out, OpenSearch Security will issue all SAML authentication requests with a mandatory password input (ForceAuthn=true)"
                );
            }

            return new SamlSettings(
                this.idpEntityId,
                singleSignOnService.getLocation(),
                singleLogoutService == null ? null : singleLogoutService.getLocation(),
                this.idpSigningCertificates(idpSsoDescriptor),
                this.opensearchSettings.get("sp.entity_id"),
                this.buildAssertionConsumerEndpoint(this.opensearchSettings.get("kibana_url")),
                this.spSignaturePrivateKey,
                this.validatorSettings
            );
        } catch (ResolverException e) {
            throw new AuthenticatorUnavailableException(e);
        }
    }

    SamlSettings getCached() throws SamlConfigException {
        Instant tempLastUpdate = null;

        if (this.metadataResolver instanceof RefreshableMetadataResolver && this.isUpdateRequired()) {
            this.cachedSamlSettings = null;
            tempLastUpdate = ((RefreshableMetadataResolver) this.metadataResolver).getLastUpdate();
        }

        if (this.cachedSamlSettings == null) {
            this.cachedSamlSettings = this.get();
            this.metadataUpdateTime = tempLastUpdate;
        }

        return this.cachedSamlSettings;
    }

    private boolean isUpdateRequired() {
        RefreshableMetadataResolver refreshableMetadataResolver = (RefreshableMetadataResolver) this.metadataResolver;

        if (this.cachedSamlSettings == null || this.metadataUpdateTime == null || refreshableMetadataResolver.getLastUpdate() == null) {
            return true;
        }

        if (refreshableMetadataResolver.getLastUpdate().isAfter(this.metadataUpdateTime)) {
            return true;
        } else {
            return false;
        }
    }

    /**
     * Skips certificates that cannot be parsed, so a broken entry in the metadata does not disable the valid ones next to it.
     */
    private List<X509Certificate> idpSigningCertificates(IDPSSODescriptor idpSsoDescriptor) throws SamlConfigException {
        List<X509Certificate> certificates = new ArrayList<>();
        CertificateException lastFailure = null;

        for (KeyDescriptor keyDescriptor : idpSsoDescriptor.getKeyDescriptors()) {
            if (UsageType.SIGNING.equals(keyDescriptor.getUse()) || UsageType.UNSPECIFIED.equals(keyDescriptor.getUse())) {
                for (X509Data x509data : keyDescriptor.getKeyInfo().getX509Datas()) {
                    for (org.opensaml.xmlsec.signature.X509Certificate x509Certificate : x509data.getX509Certificates()) {
                        try {
                            // OpenSAML's X509Support needs bcprov, which is not shipped next to BC FIPS
                            certificates.add(PemKeyReader.loadCertificateFromBase64(x509Certificate.getValue()));
                        } catch (CertificateException e) {
                            log.warn("Ignoring an invalid signing certificate in the metadata of {}.", this.idpEntityId, e);
                            lastFailure = e;
                        }
                    }
                }
            }
        }

        if (certificates.isEmpty() && lastFailure != null) {
            throw new SamlConfigException("No valid signing certificate in the metadata of " + this.idpEntityId + ".", lastFailure);
        }

        return certificates;
    }

    private SingleSignOnService findSingleSignOnService(IDPSSODescriptor idpSsoDescriptor, String binding) throws SamlConfigException {
        for (SingleSignOnService singleSignOnService : idpSsoDescriptor.getSingleSignOnServices()) {
            if (binding.equals(singleSignOnService.getBinding())) {
                return singleSignOnService;
            }
        }

        throw new SamlConfigException(
            "Could not find SingleSignOnService endpoint for binding "
                + binding
                + "; available services: "
                + idpSsoDescriptor.getSingleSignOnServices()
        );
    }

    private SingleLogoutService findSingleLogoutService(IDPSSODescriptor idpSsoDescriptor, String binding) {
        for (SingleLogoutService singleLogoutService : idpSsoDescriptor.getSingleLogoutServices()) {
            if (binding.equals(singleLogoutService.getBinding())) {
                return singleLogoutService;
            }
        }

        return null;
    }

    private String buildAssertionConsumerEndpoint(String dashboardsRoot) {

        if (dashboardsRoot.endsWith("/")) {
            return dashboardsRoot + "_opendistro/_security/saml/acs";
        } else {
            return dashboardsRoot + "/_opendistro/_security/saml/acs";
        }
    }
}
