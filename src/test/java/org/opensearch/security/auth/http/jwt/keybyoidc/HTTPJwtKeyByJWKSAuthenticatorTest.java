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

package org.opensearch.security.auth.http.jwt.keybyoidc;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import com.google.common.collect.ImmutableMap;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Appender;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.junit.Assert;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.AuthenticationFailureReason;
import org.opensearch.security.auth.http.jwt.keybyjwks.HTTPJwtKeyByJWKSAuthenticator;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.util.FakeRestRequest;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import org.mockito.ArgumentCaptor;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.opensearch.security.auth.http.jwt.keybyoidc.TestJwts.create;
import static org.opensearch.security.auth.http.jwt.keybyoidc.TestJwts.createSigned;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class HTTPJwtKeyByJWKSAuthenticatorTest {

    @Test
    public void testBasicJwksAuthentication() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);

        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNotNull("Credentials should not be null", creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
            assertThat(creds.getAttributes().get("attr.jwt.aud"), is("[\"" + TestJwts.TEST_AUDIENCE + "\"]"));
            assertThat(creds.getBackendRoles().size(), is(0));
            assertThat(creds.getAttributes().size(), is(4));
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationWithEC() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);

        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_EC_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));

        } finally {
            mockJwksServer.close();
        }
    }

    @Test
    public void testJwksAuthenticationWithInvalidECSignature() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);

        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", "Bearer invalid.jwt.token"), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);

        } finally {
            mockJwksServer.close();
        }
    }

    @Test
    public void testJwksAuthenticationWithBearerPrefix() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);

        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", "Bearer " + TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>())
                    .asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationWithRoles() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);

        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("roles_key", TestJwts.ROLES_CLAIM)
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
            assertThat(creds.getBackendRoles(), is(TestJwts.TEST_ROLES));
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationFailsWithBadSignature() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_X), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationFailsWithInvalidToken() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", "Bearer invalid.jwt.token"), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationFailsWithMissingToken() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(new HashMap<>(), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationIgnoresBasicAuth() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", "Basic dXNlcjpwYXNzd29yZA=="), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testFallbackToStaticJwtAuthenticatorWhenJwksUriMissing() {
        Settings settings = Settings.builder()
            .put("signing_key", "dGVzdC1zaWduaW5nLWtleS10aGF0LWlzLWxvbmctZW5vdWdoLWZvci1obWFjLXNoYTI1Ng==")
            .build();

        HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

        Assert.assertNotNull(jwtAuth);
        assertThat(jwtAuth.getType(), is("jwt"));
    }

    @Test
    public void testRequireExpClaimRejectsTokenWithoutExp() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).putList("required_claims", "exp").build();

            AuthCredentials creds = extractWithJwksAuthenticator(
                new HTTPJwtKeyByJWKSAuthenticator(settings, null),
                TestJwts.MC_COY_SIGNED_RSA_1
            );

            Assert.assertNull(creds);
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testRequireExpAndNbfClaimsAcceptsTokenWithBoth() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .putList("required_claims", "exp", "nbf")
                .build();

            AuthCredentials creds = extractWithJwksAuthenticator(
                new HTTPJwtKeyByJWKSAuthenticator(settings, null),
                TestJwts.MC_COY_WITH_EXP_AND_NBF_SIGNED_RSA_1
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testStaticFallbackAppliesRequireExpClaim() {
        // Without jwks_uri the authenticator delegates to HTTPJwtAuthenticator; the setting must reach it
        byte[] secret = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        JWK staticKey = new OctetSequenceKey.Builder(secret).algorithm(JWSAlgorithm.HS256).build();
        Settings settings = Settings.builder()
            .put("signing_key", Base64.getEncoder().encodeToString(secret))
            .putList("required_claims", "exp")
            .build();
        HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

        AuthCredentials withExp = extractWithJwksAuthenticator(jwtAuth, TestJwts.createSigned(TestJwts.MC_COY_WITH_EXP_ONLY, staticKey));
        Assert.assertNotNull(withExp);
        assertThat(withExp.getUsername(), is(TestJwts.MCCOY_SUBJECT));

        AuthCredentials withoutExp = extractWithJwksAuthenticator(jwtAuth, TestJwts.createSigned(TestJwts.MC_COY, staticKey));
        Assert.assertNull(withoutExp);
    }

    private static AuthCredentials extractWithJwksAuthenticator(HTTPJwtKeyByJWKSAuthenticator jwtAuth, String token) {
        return jwtAuth.extractCredentials(
            new FakeRestRequest(ImmutableMap.of("Authorization", token), new HashMap<>()).asSecurityRequest(),
            null
        );
    }

    @Test
    public void testStaticFallbackIsLoggedAtInfoNotWarn() {
        Appender mockAppender = mock(Appender.class);
        ArgumentCaptor<LogEvent> logEventCaptor = ArgumentCaptor.forClass(LogEvent.class);
        when(mockAppender.getName()).thenReturn("MockAppender");
        when(mockAppender.isStarted()).thenReturn(true);

        Logger logger = (Logger) LogManager.getLogger(HTTPJwtKeyByJWKSAuthenticator.class);
        logger.addAppender(mockAppender);
        logger.setLevel(Level.INFO);

        try {
            Settings settings = Settings.builder()
                .put("signing_key", "dGVzdC1zaWduaW5nLWtleS10aGF0LWlzLWxvbmctZW5vdWdoLWZvci1obWFjLXNoYTI1Ng==")
                .build();

            new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            org.mockito.Mockito.verify(mockAppender, atLeastOnce()).append(logEventCaptor.capture());

            List<LogEvent> events = logEventCaptor.getAllValues();
            boolean sawStaticInfoMessage = false;
            for (LogEvent event : events) {
                String message = event.getMessage().getFormattedMessage();
                if (message.contains("jwks_uri is not configured")) {
                    // The static-key path is a supported configuration, so it must not warn.
                    assertThat(event.getLevel(), is(Level.INFO));
                    sawStaticInfoMessage = true;
                }
            }
            Assert.assertTrue("Expected an INFO log about static JWT authentication", sawStaticInfoMessage);
        } finally {
            logger.removeAppender(mockAppender);
        }
    }

    @Test
    public void testFallbackToStaticJwtAuthenticatorWhenJwksUriEmpty() {
        Settings settings = Settings.builder()
            .put("jwks_uri", "")
            .put("signing_key", "dGVzdC1zaWduaW5nLWtleS10aGF0LWlzLWxvbmctZW5vdWdoLWZvci1obWFjLXNoYTI1Ng==")
            .build();

        HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

        Assert.assertNotNull(jwtAuth);
        assertThat(jwtAuth.getType(), is("jwt"));
    }

    @Test
    public void testJwksConfigurationParameters() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("cache_jwks_endpoint", false)
                .put("jwks_request_timeout_ms", 10000)
                .put("jwks_queued_thread_timeout_ms", 5000)
                .put("refresh_rate_limit_time_window_ms", 20000)
                .put("refresh_rate_limit_count", 5)
                .put("max_jwks_keys", 20)
                .put("max_jwks_response_size_bytes", 2048000)
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testKeyExchangeWithDifferentKeys() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.RSA_1);
        Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();
        HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

        try {
            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.NoKid.MC_COY_SIGNED_RSA_1), new HashMap<>())
                    .asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));

            creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.NoKid.MC_COY_SIGNED_RSA_2), new HashMap<>())
                    .asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);

        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }

        mockJwksServer = new MockJwksServer(TestJwk.Jwks.RSA_2);
        settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();
        jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

        try {
            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.NoKid.MC_COY_SIGNED_RSA_2), new HashMap<>())
                    .asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));

        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationWithUrlParameter() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("jwt_url_parameter", "access_token")
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            FakeRestRequest req = new FakeRestRequest(new HashMap<>(), new HashMap<>());
            req.params().put("access_token", TestJwts.MC_COY_SIGNED_RSA_1);

            AuthCredentials creds = jwtAuth.extractCredentials(req.asSecurityRequest(), null);

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationWithRequiredIssuerAndAudience() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("required_issuer", TestJwts.TEST_ISSUER)
                .put("required_audience", TestJwts.TEST_AUDIENCE)
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationFailsWithWrongIssuer() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("required_issuer", "Wrong Issuer")
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testJwksAuthenticationFailsWithWrongAudience() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL);
        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("required_audience", "Wrong Audience")
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testSecurityValidation_ResponseSizeExceeded() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL) {
            @Override
            protected void handleJwksRequest(
                org.apache.hc.core5.http.HttpRequest request,
                org.apache.hc.core5.http.ClassicHttpResponse response,
                org.apache.hc.core5.http.protocol.HttpContext context
            ) throws org.apache.hc.core5.http.HttpException, java.io.IOException {
                response.setCode(200);
                // Return a response that exceeds the size limit
                StringBuilder largeResponse = new StringBuilder();
                largeResponse.append("{\"keys\":[");
                for (int i = 0; i < 1000; i++) {
                    if (i > 0) largeResponse.append(",");
                    largeResponse.append("{\"kty\":\"RSA\",\"kid\":\"key").append(i).append("\",\"n\":\"");
                    for (int j = 0; j < 1000; j++) {
                        largeResponse.append("AQAB");
                    }
                    largeResponse.append("\",\"e\":\"AQAB\"}");
                }
                largeResponse.append("]}");
                response.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity(largeResponse.toString()));
            }
        };

        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("max_jwks_response_size_bytes", 1024) // Small limit
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            // Response size exceeded should cause authentication to fail (either return null or throw exception)
            try {
                AuthCredentials creds = jwtAuth.extractCredentials(
                    new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>())
                        .asSecurityRequest(),
                    null
                );
                // If no exception is thrown, credentials should be null
                Assert.assertNull(creds);
            } catch (Exception e) {
                // Exception is also acceptable for response size exceeded
                Assert.assertTrue(
                    "Expected authentication to fail due to response size exceeded",
                    e.getMessage().contains("Authentication backend failed")
                );
            }
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testSecurityValidation_KeyCountExceeded() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL) {
            @Override
            protected void handleJwksRequest(
                org.apache.hc.core5.http.HttpRequest request,
                org.apache.hc.core5.http.ClassicHttpResponse response,
                org.apache.hc.core5.http.protocol.HttpContext context
            ) throws org.apache.hc.core5.http.HttpException, java.io.IOException {
                response.setCode(200);
                // Return a response with too many keys
                StringBuilder responseBody = new StringBuilder();
                responseBody.append("{\"keys\":[");
                for (int i = 0; i < 50; i++) {
                    if (i > 0) responseBody.append(",");
                    responseBody.append("{\"kty\":\"RSA\",\"kid\":\"key").append(i).append("\",\"n\":\"AQAB\",\"e\":\"AQAB\"}");
                }
                responseBody.append("]}");
                response.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity(responseBody.toString()));
            }
        };

        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).put("max_jwks_keys", 10).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            // Key count exceeded should cause authentication to fail (either return null or throw exception)
            try {
                AuthCredentials creds = jwtAuth.extractCredentials(
                    new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>())
                        .asSecurityRequest(),
                    null
                );
                // If no exception is thrown, credentials should be null
                Assert.assertNull(creds);
            } catch (Exception e) {
                // Exception is also acceptable for key count exceeded
                Assert.assertTrue(
                    "Expected authentication to fail due to key count exceeded",
                    e.getMessage().contains("Authentication backend failed")
                );
            }
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testErrorHandling_HttpErrorResponse() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL) {
            @Override
            protected void handleJwksRequest(
                org.apache.hc.core5.http.HttpRequest request,
                org.apache.hc.core5.http.ClassicHttpResponse response,
                org.apache.hc.core5.http.protocol.HttpContext context
            ) throws org.apache.hc.core5.http.HttpException, java.io.IOException {
                response.setCode(500);
                response.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity("Internal Server Error"));
            }
        };

        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            // HTTP error should cause authentication to fail (either return null or throw exception)
            try {
                AuthCredentials creds = jwtAuth.extractCredentials(
                    new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>())
                        .asSecurityRequest(),
                    null
                );
                // If no exception is thrown, credentials should be null
                Assert.assertNull(creds);
            } catch (Exception e) {
                // Exception is also acceptable for HTTP errors
                Assert.assertTrue(
                    "Expected authentication to fail due to HTTP error",
                    e.getMessage().contains("Authentication backend failed")
                );
            }
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testErrorHandling_MalformedJwks() throws Exception {
        MockJwksServer mockJwksServer = new MockJwksServer(TestJwk.Jwks.ALL) {
            @Override
            protected void handleJwksRequest(
                org.apache.hc.core5.http.HttpRequest request,
                org.apache.hc.core5.http.ClassicHttpResponse response,
                org.apache.hc.core5.http.protocol.HttpContext context
            ) throws org.apache.hc.core5.http.HttpException, java.io.IOException {
                response.setCode(200);
                response.setEntity(new org.apache.hc.core5.http.io.entity.StringEntity("{\"keys\":[{\"invalid\":\"json\"}"));
            }
        };

        try {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            // Malformed JWKS should cause authentication to fail (either return null or throw exception)
            try {
                AuthCredentials creds = jwtAuth.extractCredentials(
                    new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>())
                        .asSecurityRequest(),
                    null
                );
                // If no exception is thrown, credentials should be null
                Assert.assertNull(creds);
            } catch (Exception e) {
                // Exception is also acceptable for malformed JWKS
                Assert.assertTrue(
                    "Expected authentication to fail due to malformed JWKS",
                    e.getMessage().contains("Authentication backend failed")
                );
            }
        } finally {
            try {
                mockJwksServer.close();
            } catch (Exception ignored) {}
        }
    }

    @Test
    public void testWrongIssuerIsRejectedWithoutFetchingJwks() throws Exception {
        CountingMockJwksServer mockJwksServer = new CountingMockJwksServer();

        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("required_issuer", "OtherIssuer")
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNull(creds);
            assertThat(mockJwksServer.jwksRequests.get(), is(0));
        } finally {
            mockJwksServer.close();
        }
    }

    @Test
    public void testRequiredIssuerStillFetchesJwksForMatchingIssuer() throws Exception {
        CountingMockJwksServer mockJwksServer = new CountingMockJwksServer();

        try {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .put("required_issuer", TestJwts.TEST_ISSUER)
                .build();

            HTTPJwtKeyByJWKSAuthenticator jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);

            AuthCredentials creds = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", TestJwts.MC_COY_SIGNED_RSA_1), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNotNull(creds);
            assertThat(creds.getUsername(), is(TestJwts.MCCOY_SUBJECT));
            assertThat(mockJwksServer.jwksRequests.get(), is(1));
        } finally {
            mockJwksServer.close();
        }
    }

    @Test
    public void forbiddenSubjectIsRejected() throws Exception {
        try (final var mockJwksServer = new CountingMockJwksServer()) {
            Settings settings = Settings.builder()
                .put("jwks_uri", mockJwksServer.getJwksUri())
                .putList("forbidden_subjects", "forbidden_subject")

                .build();

            final var jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);
            final var forbiddenSubjectJwt = createSigned(create("forbidden_subject", null, null), TestJwk.RSA_1);
            final var credentials = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", forbiddenSubjectJwt), new HashMap<>()).asSecurityRequest(),
                null
            );
            Assert.assertNotNull(credentials);
            Assert.assertTrue(credentials.isRejected());
            Assert.assertFalse(credentials.isComplete());
            assertThat(credentials.getAttemptedPrincipal(), is("forbidden_subject"));
            assertThat(credentials.getFailureReason(), is(AuthenticationFailureReason.FORBIDDEN_SUBJECT));
        }
    }

    @Test
    public void reservedPluginSubjectIsRejected() throws Exception {
        try (final var mockJwksServer = new CountingMockJwksServer()) {
            Settings settings = Settings.builder().put("jwks_uri", mockJwksServer.getJwksUri()).build();

            final var jwtAuth = new HTTPJwtKeyByJWKSAuthenticator(settings, null);
            final var pluginJwt = createSigned(create("plugin:org.opensearch.example.Plugin", null, null), TestJwk.RSA_1);
            final var credentials = jwtAuth.extractCredentials(
                new FakeRestRequest(ImmutableMap.of("Authorization", pluginJwt), new HashMap<>()).asSecurityRequest(),
                null
            );

            Assert.assertNotNull(credentials);
            Assert.assertTrue(credentials.isRejected());
            Assert.assertFalse(credentials.isComplete());
            assertThat(credentials.getAttemptedPrincipal(), is("plugin:org.opensearch.example.Plugin"));
            assertThat(credentials.getFailureReason(), is(AuthenticationFailureReason.RESERVED_SUBJECT_PREFIX));
        }
    }

    /** JWKS server that counts the key set requests it serves. */
    private static class CountingMockJwksServer extends MockJwksServer {
        private final AtomicInteger jwksRequests = new AtomicInteger();

        CountingMockJwksServer() throws java.io.IOException {
            super(TestJwk.Jwks.ALL);
        }

        @Override
        protected void handleJwksRequest(
            org.apache.hc.core5.http.HttpRequest request,
            org.apache.hc.core5.http.ClassicHttpResponse response,
            org.apache.hc.core5.http.protocol.HttpContext context
        ) throws org.apache.hc.core5.http.HttpException, java.io.IOException {
            jwksRequests.incrementAndGet();
            super.handleJwksRequest(request, response, context);
        }
    }
}
