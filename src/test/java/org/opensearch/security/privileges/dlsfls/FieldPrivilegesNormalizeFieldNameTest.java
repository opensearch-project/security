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

package org.opensearch.security.privileges.dlsfls;

import org.junit.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

public class FieldPrivilegesNormalizeFieldNameTest {

    @Test
    public void nullFieldNameIsReplacedWithNullSafeValue() {
        assertThat(FieldPrivileges.normalizeFieldName(null), is("__null__"));
    }

    @Test
    public void keywordSuffixIsStripped() {
        assertThat(FieldPrivileges.normalizeFieldName("field.keyword"), is("field"));
    }

    @Test
    public void otherFieldNamesAreUnchanged() {
        assertThat(FieldPrivileges.normalizeFieldName("field"), is("field"));
    }
}
