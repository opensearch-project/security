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

package org.opensearch.security.auth.ldap.util;

import java.time.Duration;

import org.junit.Assert;
import org.junit.Test;

import org.ldaptive.Connection;
import org.ldaptive.ConnectionConfig;
import org.ldaptive.ConnectionFactory;
import org.ldaptive.LdapException;
import org.ldaptive.ResultCode;
import org.ldaptive.SearchOperationHandle;
import org.ldaptive.SearchRequest;
import org.ldaptive.SearchResponse;
import org.ldaptive.referral.FollowSearchReferralHandler;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;

public class LdapHelperTest {

    @Test
    public void escapeDnKeepsEscapedNewline() throws Exception {
        assertThat(
            LdapHelper.escapeDn("CN=SCA-LDAP\\0ACNF:1234,OU=Groups,DC=example,DC=com"),
            equalTo("CN=SCA-LDAP\\0ACNF:1234,OU=Groups,DC=example,DC=com")
        );
    }

    @Test
    public void escapeDnLeavesPlainDnUnchanged() throws Exception {
        assertThat(LdapHelper.escapeDn("cn=rolemo4,ou=groups,o=TEST"), equalTo("cn=rolemo4,ou=groups,o=TEST"));
    }

    @Test
    public void lookupsReuseOneConnectionAndPropagateSearchFailures() throws Exception {
        ConnectionFactory factory = Mockito.mock(ConnectionFactory.class);
        Connection connection = Mockito.mock(Connection.class);
        SearchOperationHandle operation = Mockito.mock(SearchOperationHandle.class);
        Mockito.when(factory.getConnection()).thenReturn(connection);
        Mockito.when(connection.operation(Mockito.any(SearchRequest.class))).thenReturn(operation);
        Mockito.when(operation.execute())
            .thenReturn(
                SearchResponse.builder().resultCode(ResultCode.NO_SUCH_OBJECT).build(),
                SearchResponse.builder().resultCode(ResultCode.SIZE_LIMIT_EXCEEDED).build()
            );
        try (LdapHelper ldap = new LdapHelper(factory)) {
            Assert.assertNull(ldap.lookup("cn=missing", new String[0], false));
            LdapException error = Assert.assertThrows(LdapException.class, () -> ldap.lookup("cn=limited", new String[0], false));
            assertThat(error.getResultCode(), equalTo(ResultCode.SIZE_LIMIT_EXCEEDED));
        }
        Mockito.verify(factory).getConnection();
        Mockito.verify(connection).open();
        Mockito.verify(connection).close();
        Mockito.verify(factory, Mockito.never()).close();
    }

    @Test
    public void referralsUseTheDomainConfiguration() throws Exception {
        ConnectionFactory factory = Mockito.mock(ConnectionFactory.class);
        Connection connection = Mockito.mock(Connection.class);
        SearchOperationHandle operation = Mockito.mock(SearchOperationHandle.class);
        ConnectionConfig config = ConnectionConfig.builder()
            .url("ldap://directory")
            .useStartTLS(true)
            .connectTimeout(Duration.ofSeconds(7))
            .responseTimeout(Duration.ofSeconds(9))
            .build();
        Mockito.when(factory.getConnectionConfig()).thenReturn(config);
        Mockito.when(factory.getConnection()).thenReturn(connection);
        Mockito.when(connection.operation(Mockito.any(SearchRequest.class))).thenReturn(operation);
        Mockito.when(operation.execute()).thenReturn(SearchResponse.builder().resultCode(ResultCode.SUCCESS).build());
        try (LdapHelper ldap = new LdapHelper(factory)) {
            ldap.lookup("cn=ref", new String[0], true);
        }
        ArgumentCaptor<FollowSearchReferralHandler> handler = ArgumentCaptor.forClass(FollowSearchReferralHandler.class);
        Mockito.verify(operation).onSearchResult(handler.capture());
        ConnectionFactory referral = handler.getValue().getReferralConnectionFactory().getConnectionFactory("ldap://other");
        try {
            ConnectionConfig copy = referral.getConnectionConfig();
            assertThat(copy.getLdapUrl(), equalTo("ldap://other"));
            Assert.assertTrue(copy.getUseStartTLS());
            assertThat(copy.getConnectTimeout(), equalTo(config.getConnectTimeout()));
            assertThat(copy.getResponseTimeout(), equalTo(config.getResponseTimeout()));
        } finally {
            referral.close();
        }
    }
}
