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

package org.opensearch.security.test.helper.file;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.stream.Stream;

import org.junit.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.anEmptyMap;
import static org.hamcrest.Matchers.containsString;
import static org.junit.Assert.assertThrows;

public class FipsHashAdapterTests {

    private static final String UNMAPPED_BCRYPT_HASH = "$2y$12$gdh2ecVBQmwpmcAeyReicuNtXyR6GMWSfXHxtcBBqFeFz2VQ8kDZe";

    @Test
    public void unmappedBcryptHashIsRejectedWithRemedy() {
        final IllegalStateException exception = assertThrows(
            IllegalStateException.class,
            () -> FipsHashAdapter.requireNoUnmappedBcryptHash("admin:\n  hash: \"" + UNMAPPED_BCRYPT_HASH + "\"\n")
        );

        assertThat(exception.getMessage(), containsString(UNMAPPED_BCRYPT_HASH));
        assertThat(exception.getMessage(), containsString("FipsHashAdapter.BCRYPT_HASH_TO_PLAINTEXT"));
    }

    /**
     * Runs outside FIPS mode too, so that a fixture user added with a bcrypt hash but without an entry in the table fails here, and
     * not only in a FIPS test run.
     */
    @Test
    public void everyBcryptHashInTestResourcesHasPlaintext() throws Exception {
        final Path resources = Path.of(FipsHashAdapterTests.class.getResource("/internal_users.yml").toURI()).getParent();
        final Map<String, Path> unmappedHashes = new TreeMap<>();

        try (Stream<Path> files = Files.walk(resources)) {
            files.filter(Files::isRegularFile).forEach(file -> {
                final Matcher bcryptHash = FipsHashAdapter.BCRYPT_HASH.matcher(read(file));
                while (bcryptHash.find()) {
                    if (!FipsHashAdapter.BCRYPT_HASH_TO_PLAINTEXT.containsKey(bcryptHash.group())) {
                        unmappedHashes.put(bcryptHash.group(), resources.relativize(file));
                    }
                }
            });
        }

        assertThat(unmappedHashes, anEmptyMap());
    }

    private static String read(final Path file) {
        try {
            // ISO-8859-1 maps every byte, so binary resources such as key stores do not fail to decode.
            return Files.readString(file, StandardCharsets.ISO_8859_1);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read test resource " + file + ".", e);
        }
    }
}
