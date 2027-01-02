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

package org.opensearch.security.privileges.actionlevel.legacy;

import org.junit.Test;

import org.opensearch.action.admin.indices.create.CreateIndexRequestBuilder;
import org.opensearch.security.privileges.actionlevel.legacy.PrivilegesInterceptor.ReplaceResult;

import static org.opensearch.security.privileges.actionlevel.legacy.PrivilegesInterceptor.ACCESS_GRANTED_REPLACE_RESULT;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.mockito.Mockito.mock;

public class PrivilegesInterceptorResultTest {
    @Test
    public void grantsKeepIndexCreationSpecificToTheRequest() {
        CreateIndexRequestBuilder builder = mock(CreateIndexRequestBuilder.class);
        ReplaceResult result = PrivilegesInterceptor.newAccessGrantedReplaceResult(builder);
        assertFalse(result.accessDenied);
        assertFalse(result.continueEvaluation);
        assertSame(builder, result.createIndexRequestBuilder);
        assertSame(ACCESS_GRANTED_REPLACE_RESULT, PrivilegesInterceptor.newAccessGrantedReplaceResult(null));
    }
}
