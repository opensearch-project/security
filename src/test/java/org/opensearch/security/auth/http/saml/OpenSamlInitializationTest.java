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

import java.util.Collection;

import org.junit.BeforeClass;
import org.junit.Test;

import org.opensaml.xmlsec.EncryptionConfiguration;
import org.opensaml.xmlsec.SecurityConfigurationSupport;
import org.opensaml.xmlsec.agreement.KeyAgreementParameter;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.derivation.impl.PBKDF2;
import org.opensaml.xmlsec.encryption.support.EncryptionConstants;
import org.opensaml.xmlsec.encryption.support.KeyAgreementEncryptionConfiguration;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.nullValue;

public class OpenSamlInitializationTest {

    @BeforeClass
    public static void initializeOpenSaml() {
        HTTPSamlAuthenticator.ensureOpenSamlInitialization();
    }

    @Test
    public void derivesEcdhKeysWithPbkdf2WithoutSettingASystemProperty() {
        EncryptionConfiguration encryptionConfiguration = SecurityConfigurationSupport.getGlobalEncryptionConfiguration();
        KeyAgreementEncryptionConfiguration ecdhConfiguration = encryptionConfiguration.getKeyAgreementConfigurations()
            .values()
            .stream()
            .filter(configuration -> EncryptionConstants.ALGO_ID_KEYAGREEMENT_ECDH_ES.equals(configuration.getAlgorithm()))
            .findFirst()
            .orElseThrow();
        Collection<KeyAgreementParameter> parameters = ecdhConfiguration.getParameters();

        assertThat(parameters, contains(instanceOf(PBKDF2.class)));
        assertThat(System.getProperty(DefaultSecurityConfigurationBootstrap.CONFIG_PROPERTY_ECDH_DEFAULT_KDF), nullValue());
    }
}
