/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlic.rest.api;

import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.support.ConfigConstants;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

public class SecurityApiDependenciesTest {

    @Test
    public void updateRestApiMaxStringLengthKeepsOtherSettings() {
        final SecurityApiDependencies dependencies = new SecurityApiDependencies(
            null,
            null,
            null,
            null,
            null,
            Settings.builder()
                .put(ConfigConstants.SECURITY_RESTAPI_PASSWORD_VALIDATION_REGEX, "^.{12,}$")
                .put(ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH, 4096)
                .build()
        );

        dependencies.updateRestApiMaxStringLength(100);

        assertThat(dependencies.settings().getAsInt(ConfigConstants.SECURITY_RESTAPI_MAX_STRING_LENGTH, -1), is(100));
        assertThat(dependencies.settings().get(ConfigConstants.SECURITY_RESTAPI_PASSWORD_VALIDATION_REGEX), is("^.{12,}$"));
    }
}
