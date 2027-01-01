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

import java.util.ArrayList;
import java.util.List;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;

import org.opensearch.secure_sm.AccessController;

import org.ldaptive.Connection;
import org.ldaptive.ConnectionFactory;
import org.ldaptive.DerefAliases;
import org.ldaptive.FilterTemplate;
import org.ldaptive.LdapEntry;
import org.ldaptive.LdapException;
import org.ldaptive.ResultCode;
import org.ldaptive.SearchRequest;
import org.ldaptive.SearchResponse;
import org.ldaptive.SearchScope;
import org.ldaptive.referral.DefaultReferralConnectionFactory;
import org.ldaptive.referral.FollowSearchReferralHandler;

/** A request owns one lazily opened search connection, independent of any user credential bind. */
public final class LdapHelper implements AutoCloseable {
    private final ConnectionFactory factory;
    private final boolean ownsFactory;
    private Connection connection;

    public LdapHelper(ConnectionFactory factory) {
        this(factory, false);
    }

    private LdapHelper(ConnectionFactory factory, boolean ownsFactory) {
        this.factory = factory;
        this.ownsFactory = ownsFactory;
    }

    public static LdapHelper owning(ConnectionFactory factory) {
        return new LdapHelper(factory, true);
    }

    @Override
    public void close() {
        try {
            if (connection != null) {
                connection.close();
            }
        } finally {
            if (ownsFactory) {
                factory.close();
            }
        }
    }

    private static final FilterTemplate ALL = FilterTemplate.builder().filter("(objectClass=*)").build();

    public List<LdapEntry> search(
        final String unescapedDn,
        FilterTemplate filter,
        final SearchScope searchScope,
        final String[] returnAttributes,
        boolean shouldFollowReferrals
    ) throws LdapException {

        try {
            final String baseDn = escapeDn(unescapedDn);
            return AccessController.doPrivilegedChecked(() -> {
                if (connection == null) {
                    connection = factory.getConnection();
                    connection.open();
                }

                SearchRequest request = SearchRequest.builder()
                    .dn(baseDn)
                    .filter(filter)
                    .scope(searchScope)
                    .aliases(DerefAliases.ALWAYS)
                    .returnAttributes(returnAttributes)
                    .build();

                var search = connection.operation(request);
                if (shouldFollowReferrals) {
                    search.onSearchResult(
                        new FollowSearchReferralHandler(new DefaultReferralConnectionFactory(factory.getConnectionConfig()))
                    );
                }
                final SearchResponse response = search.execute();
                if (response.getResultCode() != ResultCode.SUCCESS) {
                    throw new LdapException(response);
                }
                return new ArrayList<>(response.getEntries());
            });
        } catch (InvalidNameException e) {
            throw new RuntimeException(e);
        }
    }

    public LdapEntry lookup(final String unescapedDn, final String[] returnAttributes, boolean shouldFollowReferrals) throws LdapException {

        try {
            List<LdapEntry> entries = search(unescapedDn, ALL, SearchScope.OBJECT, returnAttributes, shouldFollowReferrals);
            return entries.size() == 1 ? entries.get(0) : null;
        } catch (LdapException e) {
            if (e.getResultCode() == ResultCode.NO_SUCH_OBJECT || (!shouldFollowReferrals && e.getResultCode() == ResultCode.REFERRAL)) {
                return null;
            }
            throw e;
        }
    }

    static String escapeDn(String dn) throws InvalidNameException {
        return new LdapName(dn).toString();
    }

}
