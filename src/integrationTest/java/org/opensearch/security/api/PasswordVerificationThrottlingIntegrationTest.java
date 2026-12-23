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

package org.opensearch.security.api;

import org.hamcrest.Matcher;
import org.junit.ClassRule;
import org.junit.Rule;
import org.junit.Test;

import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.LocalOpenSearchCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.test.framework.cluster.TestRestClient.HttpResponse;
import org.opensearch.test.framework.log.LogCapturingAppender;
import org.opensearch.test.framework.log.LogsRule;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.OpenSearchSecurityPlugin.PLUGINS_PREFIX;
import static org.opensearch.security.api.PatchPayloadHelper.addOp;
import static org.opensearch.security.api.PatchPayloadHelper.patch;
import static org.opensearch.test.framework.matcher.RestMatchers.isOk;
import static org.opensearch.test.framework.matcher.RestMatchers.isUnauthorized;

/**
 * With password verification throttling on, a failed login is remembered on the node that checked it. Each way of
 * changing a password must clear that on every node: the new password works at once and the old one no longer does.
 * Flushing the cache of one user clears it for that user only.
 */
public class PasswordVerificationThrottlingIntegrationTest extends AbstractApiIntegrationTest {

    private static final String OLD_PASSWORD = "Kq7vRw2xLm4zPd";
    private static final String NEW_PASSWORD = "Zt9pXc3nHb6yWs";
    private static final String WRONG_PASSWORD = "Wrong-password-1";
    private static final String THROTTLE_LOGGER = PasswordVerificationThrottle.class.getName();

    private static final TestSecurityConfig.User PUT_USER = new TestSecurityConfig.User("put-user").password(OLD_PASSWORD);
    private static final TestSecurityConfig.User PATCH_USER = new TestSecurityConfig.User("patch-user").password(OLD_PASSWORD);
    private static final TestSecurityConfig.User ACCOUNT_USER = new TestSecurityConfig.User("account-user").password(OLD_PASSWORD);
    private static final TestSecurityConfig.User FLUSHED_USER = new TestSecurityConfig.User("flushed-user").password(OLD_PASSWORD);
    private static final TestSecurityConfig.User OTHER_USER = new TestSecurityConfig.User("other-user").password(OLD_PASSWORD);

    @ClassRule
    public static LocalCluster localCluster = clusterBuilder().nodeSetting(
        ConfigConstants.SECURITY_AUTH_PASSWORD_VERIFICATION_THROTTLING_ENABLED,
        true
    ).users(PUT_USER, PATCH_USER, ACCOUNT_USER, FLUSHED_USER, OTHER_USER).build();

    @Rule
    public LogsRule logsRule = new LogsRule(THROTTLE_LOGGER);

    @Test
    public void passwordChangedWithPutIsAcceptedAtOnce() throws Exception {
        rememberFailedLoginWithNewPassword(PUT_USER);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.putJson(apiPath("internalusers", PUT_USER.getName()), passwordPayload(NEW_PASSWORD)), isOk());
        }
        assertOnlyNewPasswordIsAccepted(PUT_USER);
    }

    @Test
    public void passwordChangedWithPatchIsAcceptedAtOnce() throws Exception {
        rememberFailedLoginWithNewPassword(PATCH_USER);
        try (TestRestClient client = localCluster.getRestClient(ADMIN_USER)) {
            assertThat(client.patch(apiPath("internalusers", PATCH_USER.getName()), patch(addOp("password", NEW_PASSWORD))), isOk());
        }
        assertOnlyNewPasswordIsAccepted(PATCH_USER);
    }

    @Test
    public void passwordChangedThroughTheAccountApiIsAcceptedAtOnce() throws Exception {
        rememberFailedLoginWithNewPassword(ACCOUNT_USER);
        try (TestRestClient client = localCluster.getRestClient(ACCOUNT_USER.getName(), OLD_PASSWORD)) {
            assertThat(
                client.putJson(
                    apiPath("account"),
                    (builder, params) -> builder.startObject()
                        .field("current_password", OLD_PASSWORD)
                        .field("password", NEW_PASSWORD)
                        .endObject()
                ),
                isOk()
            );
        }
        assertOnlyNewPasswordIsAccepted(ACCOUNT_USER);
    }

    @Test
    public void userCacheFlushForgetsOnlyThatUsersFailedChecks() throws Exception {
        final int nodes = localCluster.nodes().size();
        // A wrong password of each user is checked and remembered on every node ...
        assertLoginOnEveryNode(FLUSHED_USER.getName(), WRONG_PASSWORD, isUnauthorized());
        assertLoginOnEveryNode(OTHER_USER.getName(), WRONG_PASSWORD, isUnauthorized());
        assertThat("remembered before the flush", rejectedAsRememberedOnEveryNode(FLUSHED_USER), equalTo(nodes));

        // ... until the cache of one of them is flushed.
        try (TestRestClient client = localCluster.getAdminCertRestClient()) {
            assertThat(client.delete(String.join("/", PLUGINS_PREFIX, "api", "cache", "user", FLUSHED_USER.getName())), isOk());
        }

        assertThat("checked again after the flush", rejectedAsRememberedOnEveryNode(FLUSHED_USER), equalTo(0));
        assertThat("another user is still remembered", rejectedAsRememberedOnEveryNode(OTHER_USER), equalTo(nodes));
    }

    /**
     * Logs in with the wrong password on every node and counts the nodes that rejected it as a remembered failed check,
     * without checking it again.
     */
    private int rejectedAsRememberedOnEveryNode(final TestSecurityConfig.User user) {
        LogCapturingAppender.enable(THROTTLE_LOGGER); // drops the messages captured so far
        assertLoginOnEveryNode(user.getName(), WRONG_PASSWORD, isUnauthorized());
        final String remembered = "Credentials for user " + user.getName() + " found in incorrect-credential cache, rejecting";
        return (int) LogCapturingAppender.getLogMessagesAsString().stream().filter(remembered::equals).count();
    }

    /** The old password works; a login with the new one fails on every node, which remembers the failed check. */
    private void rememberFailedLoginWithNewPassword(final TestSecurityConfig.User user) {
        assertLoginOnEveryNode(user.getName(), OLD_PASSWORD, isOk());
        assertLoginOnEveryNode(user.getName(), NEW_PASSWORD, isUnauthorized());
    }

    private void assertOnlyNewPasswordIsAccepted(final TestSecurityConfig.User user) {
        assertLoginOnEveryNode(user.getName(), NEW_PASSWORD, isOk());
        assertLoginOnEveryNode(user.getName(), OLD_PASSWORD, isUnauthorized());
    }

    private void assertLoginOnEveryNode(final String user, final String password, final Matcher<HttpResponse> expected) {
        for (LocalOpenSearchCluster.Node node : localCluster.nodes()) {
            try (TestRestClient client = node.getRestClient(user, password)) {
                final HttpResponse response = client.getAuthInfo();
                assertThat(node.getNodeName() + ": " + response.getBody(), response, expected);
            }
        }
    }

    private static ToXContentObject passwordPayload(final String password) {
        return (builder, params) -> builder.startObject().field("password", password).endObject();
    }
}
