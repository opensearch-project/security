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

package org.opensearch.security.action.configupdate;

import java.io.IOException;

import org.junit.Test;

import org.opensearch.Version;
import org.opensearch.common.io.stream.BytesStreamOutput;
import org.opensearch.core.common.io.stream.StreamInput;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.arrayContaining;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

public class ConfigUpdateRequestTests {

    @Test
    public void writeRequestCarriesEntityNamesAndReloads() throws IOException {
        final ConfigUpdateRequest original = new ConfigUpdateRequest(new String[] { "internalusers" }, new String[] { "alice", "bob" });

        final ConfigUpdateRequest roundTripped = roundTrip(original, Version.CURRENT);

        assertThat(roundTripped.getConfigTypes(), arrayContaining("internalusers"));
        assertThat(roundTripped.getEntityNames(), arrayContaining("alice", "bob"));
        assertThat(roundTripped.isReloadConfiguration(), is(true));
    }

    @Test
    public void flushRequestDoesNotReload() throws IOException {
        final ConfigUpdateRequest original = new ConfigUpdateRequest("internalusers", new String[] { "alice" });

        final ConfigUpdateRequest roundTripped = roundTrip(original, Version.CURRENT);

        assertThat(roundTripped.getEntityNames(), arrayContaining("alice"));
        assertThat(roundTripped.isReloadConfiguration(), is(false));
    }

    @Test
    public void olderNodesReceiveNoEntityNamesForConfigWrites() throws IOException {
        final ConfigUpdateRequest original = new ConfigUpdateRequest(new String[] { "internalusers" }, new String[] { "alice" });

        try (BytesStreamOutput out = new BytesStreamOutput()) {
            out.setVersion(Version.V_3_10_0);
            original.writeTo(out);
            try (StreamInput in = out.bytes().streamInput()) {
                in.setVersion(Version.V_3_10_0);
                final ConfigUpdateRequest deserialized = new ConfigUpdateRequest(in);
                assertThat(deserialized.getEntityNames(), nullValue());
                assertThat(deserialized.isReloadConfiguration(), is(true));
            }
        }
    }

    @Test
    public void olderFlushRequestsStillSkipReload() throws IOException {
        final ConfigUpdateRequest original = new ConfigUpdateRequest("internalusers", new String[] { "alice" });

        try (BytesStreamOutput out = new BytesStreamOutput()) {
            out.setVersion(Version.V_3_10_0);
            original.writeTo(out);
            try (StreamInput in = out.bytes().streamInput()) {
                in.setVersion(Version.V_3_10_0);
                final ConfigUpdateRequest deserialized = new ConfigUpdateRequest(in);
                assertThat(deserialized.getEntityNames(), arrayContaining("alice"));
                assertThat(deserialized.isReloadConfiguration(), is(false));
            }
        }
    }

    private static ConfigUpdateRequest roundTrip(final ConfigUpdateRequest original, final Version version) throws IOException {
        try (BytesStreamOutput out = new BytesStreamOutput()) {
            out.setVersion(version);
            original.writeTo(out);
            try (StreamInput in = out.bytes().streamInput()) {
                in.setVersion(version);
                return new ConfigUpdateRequest(in);
            }
        }
    }
}
