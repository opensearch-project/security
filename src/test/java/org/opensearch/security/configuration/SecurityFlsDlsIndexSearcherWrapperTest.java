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

package org.opensearch.security.configuration;

import org.junit.Test;

import org.opensearch.Version;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.index.Index;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

public class SecurityFlsDlsIndexSearcherWrapperTest {

    private static IndexMetadata index(String name, String alias) {
        return IndexMetadata.builder(name)
            .settings(
                Settings.builder()
                    .put(IndexMetadata.SETTING_VERSION_CREATED, Version.CURRENT)
                    .put(IndexMetadata.SETTING_INDEX_UUID, name + "-uuid")
            )
            .numberOfShards(1)
            .numberOfReplicas(0)
            .putAlias(AliasMetadata.builder(alias))
            .build();
    }

    @Test
    public void requestIndexMatchesIndexByNameAndByAlias() {
        IndexMetadata indexA = index("index-a", "alias-a");
        IndexMetadata indexB = index("index-b", "alias-b");
        Metadata metadata = Metadata.builder().put(indexA, false).put(indexB, false).build();
        Index index = indexA.getIndex();

        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest("index-a", index, metadata), is(true));
        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest("alias-a", index, metadata), is(true));
    }

    @Test
    public void requestIndexDoesNotMatchOtherIndices() {
        IndexMetadata indexA = index("index-a", "alias-a");
        IndexMetadata indexB = index("index-b", "alias-b");
        Metadata metadata = Metadata.builder().put(indexA, false).put(indexB, false).build();
        Index index = indexA.getIndex();

        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest("index-b", index, metadata), is(false));
        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest("alias-b", index, metadata), is(false));
        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest("unknown", index, metadata), is(false));
        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest(null, index, metadata), is(false));
    }

    @Test
    public void requestIndexMatchesAliasOfSeveralIndices() {
        IndexMetadata indexA = index("index-a", "shared-alias");
        IndexMetadata indexB = index("index-b", "shared-alias");
        Metadata metadata = Metadata.builder().put(indexA, false).put(indexB, false).build();

        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest("shared-alias", indexA.getIndex(), metadata), is(true));
        assertThat(SecurityFlsDlsIndexSearcherWrapper.isIndexOfRequest("shared-alias", indexB.getIndex(), metadata), is(true));
    }
}
