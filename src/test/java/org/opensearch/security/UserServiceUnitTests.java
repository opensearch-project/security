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

package org.opensearch.security;

import java.util.List;
import java.util.Optional;

import org.junit.Test;

import org.opensearch.security.user.UserService;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

public class UserServiceUnitTests {

    @Test
    public void restrictedFromUsername() {
        final var restricted = Optional.of("The account name must not contain ':', '*' or '?', and must not start and end with '/'.");
        assertThat(UserService.restrictedFromUsername("aaaa"), is(Optional.empty()));
        // ':' and the names that are patterns in a role mapping "users" entry: wildcards, and a name enclosed in '/' (a regular
        // expression). A lone "/" is included because it fails to compile as a regular expression. Encoded forms are decoded first.
        for (final String name : List.of("aaaa:bbb", "aaaa*", "aa?aa", "/aaaa/", "/a.b+/", "//", "/", "aaaa%2A", "aaaa%3Abbb")) {
            assertThat(UserService.restrictedFromUsername(name), is(restricted));
        }
        // A '/' that does not both start and end the name, and regex characters without the enclosing slashes, are ordinary.
        for (final String name : List.of("a/b", "/aaaa", "aaaa/", "a.b+c")) {
            assertThat(UserService.restrictedFromUsername(name), is(Optional.empty()));
        }
    }
}
