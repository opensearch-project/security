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

import java.util.List;

import org.junit.Test;

import org.opensearch.common.settings.Settings;

import org.opensaml.saml.saml2.core.NameID;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

public class SamlValidatorSettingsTest {

    @Test
    public void readsValidatorSettingsWithJavaSamlDefaults() {
        SamlValidatorSettings defaults = SamlValidatorSettings.fromAuthDomainSettings(Settings.EMPTY);
        assertThat(defaults.strict(), is(true));
        assertThat(defaults.wantXmlValidation(), is(true));
        assertThat(defaults.wantNameId(), is(true));
        assertThat(defaults.rejectUnsolicitedResponsesWithInResponseTo(), is(true));
        assertThat(defaults.allowDuplicatedAttributeName(), is(false));
        assertThat(defaults.uniqueIdPrefix(), nullValue());

        Settings configured = Settings.builder()
            .put("validator.strict", "false")
            .put("validator.security.requested_authncontext", "urn:a, urn:b")
            .put("validator.sp.nameidformat", NameID.PERSISTENT)
            .build();
        SamlValidatorSettings settings = SamlValidatorSettings.fromAuthDomainSettings(configured);
        assertThat(settings.strict(), is(false));
        assertThat(settings.requestedAuthnContext(), equalTo(List.of("urn:a", "urn:b")));
        assertThat(settings.spNameIdFormat(), is(NameID.PERSISTENT));
    }
}
