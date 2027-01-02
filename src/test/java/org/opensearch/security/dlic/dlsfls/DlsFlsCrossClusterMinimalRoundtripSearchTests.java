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

package org.opensearch.security.dlic.dlsfls;

import org.opensearch.security.privileges.PrivilegesEvaluator.PrivilegeEvaluationMode;

public class DlsFlsCrossClusterMinimalRoundtripSearchTests extends DlsFlsCrossClusterSearchTest {

    public DlsFlsCrossClusterMinimalRoundtripSearchTests(PrivilegeEvaluationMode evaluatorUnderTest) {
        super(evaluatorUnderTest);
    }

    @Override
    protected boolean ccsMinimizeRoundtrips() {
        return true;
    }
}
