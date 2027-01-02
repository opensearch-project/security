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

package org.opensearch.security.dlic.rest.api;

import org.junit.Test;

import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.InternalUserV7;
import org.opensearch.security.securityconf.impl.v7.RoleV7;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.arrayContaining;
import static org.hamcrest.Matchers.nullValue;

public class InternalUserCacheInvalidationNamesTest {

    @Test
    public void singleInternalUserWriteCarriesThatUser() {
        SecurityDynamicConfiguration<InternalUserV7> configuration = SecurityDynamicConfiguration.empty(CType.INTERNALUSERS);
        SecurityConfiguration securityConfiguration = SecurityConfiguration.of("alice", configuration);

        assertThat(securityConfiguration.affectedEntityNames(), arrayContaining("alice"));
        assertThat(
            AbstractApiAction.internalUserCacheInvalidationNames(CType.INTERNALUSERS, securityConfiguration.affectedEntityNames()),
            arrayContaining("alice")
        );
    }

    @Test
    public void multiEntityInternalUsersPatchCarriesEveryPatchedUser() {
        SecurityDynamicConfiguration<InternalUserV7> configuration = SecurityDynamicConfiguration.empty(CType.INTERNALUSERS);
        SecurityConfiguration securityConfiguration = SecurityConfiguration.of(null, configuration)
            .withAffectedEntityNames(new String[] { "alice", "bob" });

        assertThat(securityConfiguration.affectedEntityNames(), arrayContaining("alice", "bob"));
        assertThat(
            AbstractApiAction.internalUserCacheInvalidationNames(CType.INTERNALUSERS, securityConfiguration.affectedEntityNames()),
            arrayContaining("alice", "bob")
        );
    }

    @Test
    public void rolesWriteDoesNotNarrowCacheInvalidation() {
        SecurityDynamicConfiguration<RoleV7> configuration = SecurityDynamicConfiguration.empty(CType.ROLES);
        SecurityConfiguration securityConfiguration = SecurityConfiguration.of("readall", configuration);

        assertThat(
            AbstractApiAction.internalUserCacheInvalidationNames(CType.ROLES, securityConfiguration.affectedEntityNames()),
            nullValue()
        );
    }

    @Test
    public void unknownInternalUserSetFallsBackToFullInvalidation() {
        assertThat(AbstractApiAction.internalUserCacheInvalidationNames(CType.INTERNALUSERS, null), nullValue());
        assertThat(AbstractApiAction.internalUserCacheInvalidationNames(CType.INTERNALUSERS, new String[0]), nullValue());
    }
}
