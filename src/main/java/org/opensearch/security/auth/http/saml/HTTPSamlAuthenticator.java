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

package org.opensearch.security.auth.http.saml;

import java.io.StringReader;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.ServiceLoader;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.common.annotations.VisibleForTesting;
import org.apache.commons.lang3.StringEscapeUtils;
import org.apache.http.HttpStatus;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.rest.RestRequest;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.auth.Destroyable;
import org.opensearch.security.auth.HTTPAuthenticator;
import org.opensearch.security.auth.http.jwt.AbstractHTTPJwtAuthenticator;
import org.opensearch.security.auth.http.jwt.keybyoidc.AuthenticatorUnavailableException;
import org.opensearch.security.auth.http.jwt.keybyoidc.BadCredentialsException;
import org.opensearch.security.auth.http.jwt.keybyoidc.KeyProvider;
import org.opensearch.security.filter.OpenSearchRequest;
import org.opensearch.security.filter.SecurityRequest;
import org.opensearch.security.filter.SecurityRequestChannelUnsupported;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.opensaml.integration.SecurityXMLObjectProviderInitializer;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.PemKeyReader;
import org.opensearch.security.user.AuthCredentials;

import com.nimbusds.jose.jwk.JWK;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.component.DestructableComponent;
import net.shibboleth.shared.xml.XMLParserException;
import net.shibboleth.shared.xml.impl.BasicParserPool;
import org.opensaml.core.config.ConfigurationProperties;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.config.InitializationException;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.config.Initializer;
import org.opensaml.core.config.provider.PropertiesAdapter;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.metadata.resolver.MetadataResolver;
import org.opensaml.saml.metadata.resolver.impl.AbstractMetadataResolver;
import org.opensaml.saml.metadata.resolver.impl.AbstractReloadingMetadataResolver;
import org.opensaml.saml.metadata.resolver.impl.DOMMetadataResolver;
import org.opensaml.security.config.GlobalNamedCurveRegistryInitializer;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.config.impl.XMLObjectProviderInitializer;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.w3c.dom.Element;

import static org.opensearch.security.OpenSearchSecurityPlugin.LEGACY_OPENDISTRO_PREFIX;
import static org.opensearch.security.OpenSearchSecurityPlugin.PLUGINS_PREFIX;

public class HTTPSamlAuthenticator implements HTTPAuthenticator, Destroyable {
    protected final static Logger log = LogManager.getLogger(HTTPSamlAuthenticator.class);

    public static final String IDP_METADATA_URL = "idp.metadata_url";
    public static final String IDP_METADATA_FILE = "idp.metadata_file";
    public static final String IDP_METADATA_CONTENT = "idp.metadata_content";

    public static final String API_AUTHTOKEN_SUFFIX = "api/authtoken";
    private static final String AUTHINFO_SUFFIX = "authinfo";
    private static final String REGEX_PATH_PREFIX = "/(" + LEGACY_OPENDISTRO_PREFIX + "|" + PLUGINS_PREFIX + ")/" + "(.*)";
    private static final Pattern PATTERN_PATH_PREFIX = Pattern.compile(REGEX_PATH_PREFIX);

    private static boolean openSamlInitialized = false;
    public static final String SAML_TYPE = "saml";

    private String subjectKey;
    private String rolesKey;
    private String kibanaRootUrl;
    private String spSignatureAlgorithm;
    private Boolean useForceAuthn;
    private PrivateKey spSignaturePrivateKey;
    private Saml2SettingsProvider saml2SettingsProvider;
    private MetadataResolver metadataResolver;
    private AuthTokenProcessorHandler authTokenProcessorHandler;
    @VisibleForTesting
    protected HTTPJwtAuthenticator httpJwtAuthenticator;
    private Settings jwtSettings;

    private static int resolverIdCounter = 0;

    public HTTPSamlAuthenticator(final Settings settings, final Path configPath) {
        try {
            ensureOpenSamlInitialization();

            rolesKey = settings.get("roles_key");
            subjectKey = settings.get("subject_key");
            kibanaRootUrl = settings.get("kibana_url");
            spSignatureAlgorithm = settings.get("sp.signature_algorithm", SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
            spSignaturePrivateKey = getSpSignaturePrivateKey(settings, configPath);
            if (spSignaturePrivateKey != null) {
                SamlRequests.requireSignatureAlgorithm(spSignatureAlgorithm);
            }
            useForceAuthn = settings.getAsBoolean("sp.forceAuthn", null);

            if (rolesKey == null || rolesKey.isEmpty()) {
                log.warn("roles_key is not configured, will only extract subject from SAML");
                rolesKey = null;
            }

            if (subjectKey == null || subjectKey.isEmpty()) {
                // If subjectKey == null, get subject from the NameID element.
                // Thus, this is a valid configuration.
                subjectKey = null;
            }

            if (kibanaRootUrl == null) {
                throw new Exception("kibana_url is unconfigured");
            }

            this.metadataResolver = createMetadataResolver(settings, configPath);

            this.saml2SettingsProvider = new Saml2SettingsProvider(settings, this.metadataResolver, spSignaturePrivateKey);

            try {
                this.saml2SettingsProvider.getCached();
            } catch (Exception e) {
                log.debug(
                    "Exception while initializing Saml2SettingsProvider. Possibly, the IdP is unreachable right now. This is recoverable by a meta data refresh.",
                    e
                );
            }

            this.jwtSettings = this.createJwtAuthenticatorSettings(settings);

            this.authTokenProcessorHandler = new AuthTokenProcessorHandler(settings, jwtSettings, this.saml2SettingsProvider);

            this.httpJwtAuthenticator = new HTTPJwtAuthenticator(this.jwtSettings, configPath);

        } catch (Exception e) {
            log.error("Error creating HTTPSamlAuthenticator. SAML authentication will not work", e);
            // The metadata resolver may already be running, and this authenticator will never be destroyed otherwise
            try {
                destroy();
            } catch (Exception cleanupFailure) {
                // Keep the original failure as the cause
                e.addSuppressed(cleanupFailure);
            }
            throw new RuntimeException(e);
        }
    }

    @Override
    public AuthCredentials extractCredentials(final SecurityRequest request, final ThreadContext threadContext)
        throws OpenSearchSecurityException {
        Matcher matcher = PATTERN_PATH_PREFIX.matcher(request.path());
        final String suffix = matcher.matches() ? matcher.group(2) : null;
        if (API_AUTHTOKEN_SUFFIX.equals(suffix)) {
            return null;
        }

        AuthCredentials authCredentials = this.httpJwtAuthenticator.extractCredentials(request, threadContext);

        if (AUTHINFO_SUFFIX.equals(suffix)) {
            // A rejected credential has no SAML session to log out of
            this.initLogoutUrl(threadContext, authCredentials != null && authCredentials.isRejected() ? null : authCredentials);
        }

        return authCredentials;
    }

    @Override
    public String getType() {
        return SAML_TYPE;
    }

    @Override
    public Optional<SecurityResponse> reRequestAuthentication(final SecurityRequest request, final AuthCredentials authCredentials) {
        try {
            Matcher matcher = PATTERN_PATH_PREFIX.matcher(request.path());
            final String suffix = matcher.matches() ? matcher.group(2) : null;

            if (API_AUTHTOKEN_SUFFIX.equals(suffix)) {
                // Verficiation of SAML ASC endpoint only works with RestRequests
                if (!(request instanceof OpenSearchRequest)) {
                    throw new SecurityRequestChannelUnsupported(
                        API_AUTHTOKEN_SUFFIX + " not supported for request of type " + request.getClass().getName()
                    );
                } else {
                    final OpenSearchRequest openSearchRequest = (OpenSearchRequest) request;
                    final RestRequest restRequest = openSearchRequest.breakEncapsulationForRequest();
                    Optional<SecurityResponse> restResponse = this.authTokenProcessorHandler.handle(restRequest);
                    if (restResponse.isPresent()) {
                        return restResponse;
                    }
                }
            }

            final SamlSettings samlSettings = this.saml2SettingsProvider.getCached();
            return Optional.of(
                new SecurityResponse(HttpStatus.SC_UNAUTHORIZED, Map.of("WWW-Authenticate", getWwwAuthenticateHeader(samlSettings)), "")
            );
        } catch (Exception e) {
            if (e instanceof SecurityRequestChannelUnsupported) {
                throw (SecurityRequestChannelUnsupported) e;
            }
            log.error("Error in reRequestAuthentication()", e);
            return Optional.empty();
        }
    }

    private String getWwwAuthenticateHeader(SamlSettings samlSettings) throws Exception {
        SamlRequests.AuthnRequestRedirect authnRequest = new SamlRequests(samlSettings, this.spSignatureAlgorithm).authnRequest(
            this.isForceAuthn(samlSettings)
        );

        return "X-Security-IdP realm=\"OpenSearch Security\" location=\""
            + StringEscapeUtils.escapeJava(authnRequest.location())
            + "\" requestId=\""
            + StringEscapeUtils.escapeJava(authnRequest.id())
            + "\"";
    }

    private boolean isForceAuthn(SamlSettings samlSettings) {
        if (this.useForceAuthn != null) {
            return this.useForceAuthn.booleanValue();
        }
        // Without single logout the IdP session outlives the logout, so the next login must ask for the password again
        return samlSettings.idpSingleLogoutServiceUrl() == null;
    }

    private PrivateKey getSpSignaturePrivateKey(Settings settings, Path configPath) throws Exception {
        try {
            PrivateKey result = PemKeyReader.loadKeyFromStream(
                settings.get("sp.signature_private_key_password"),
                PemKeyReader.resolveStream("sp.signature_private_key", settings)
            );

            if (result == null) {
                result = PemKeyReader.loadKeyFromFile(
                    settings.get("sp.signature_private_key_password"),
                    PemKeyReader.resolve("sp.signature_private_key_filepath", settings, configPath, false)
                );
            }

            return result;
        } catch (Exception e) {
            throw new Exception("Invalid value for sp.signature_private_key", e);
        }
    }

    @Override
    @SuppressWarnings("removal")
    // FIXME: This will be removed in OpenSAML 6.0, so it is still unclear what the replacement will be.
    public void destroy() {
        // Since OpenSAML 5.3 (JSSH-71), destroy() no longer stops the refresh timer of metadata_url and metadata_file resolvers
        if (this.metadataResolver instanceof AbstractReloadingMetadataResolver reloadingMetadataResolver) {
            reloadingMetadataResolver.tearDownAbstractDynamicMetadataResolver();
        }
        if (this.metadataResolver instanceof DestructableComponent) {
            ((DestructableComponent) this.metadataResolver).destroy();
        }
    }

    static void ensureOpenSamlInitialization() {
        if (openSamlInitialized) {
            return;
        }

        try {
            AccessController.doPrivilegedChecked(() -> {
                Thread thread = Thread.currentThread();
                ClassLoader originalClassLoader = thread.getContextClassLoader();
                try {
                    thread.setContextClassLoader(InitializationService.class.getClassLoader());
                    initializeOpenSAMLConfiguration();
                } catch (InitializationException e) {
                    throw new RuntimeException(e.getCause());
                } finally {
                    thread.setContextClassLoader(originalClassLoader);
                }

                openSamlInitialized = true;
            });
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static void initializeOpenSAMLConfiguration() throws InitializationException {
        log.info("Initializing OpenSAML using the Java Services API");

        ConfigurationService.setDefaultConfigurationPropertiesSource(HTTPSamlAuthenticator::openSamlConfigurationProperties);
        final ServiceLoader<Initializer> serviceLoader = ServiceLoader.load(Initializer.class);
        for (Initializer initializer : serviceLoader) {
            if (initializer instanceof GlobalNamedCurveRegistryInitializer) {
                // The curves it registers need bcprov (org.bouncycastle.jce.ECNamedCurveTable), which BC FIPS does not provide.
                // Without the registry OpenSAML cannot write EC public keys as KeyValue, which this plugin does not do.
                log.debug("Skipping {}", initializer.getClass().getName());
            } else if (initializer instanceof XMLObjectProviderInitializer) {
                // replace initialization of X509 builders which support Cleaner with our own solution
                new SecurityXMLObjectProviderInitializer().init();
            } else {
                initializer.init();
            }
        }
    }

    /**
     * The configuration properties OpenSAML reads, for example while it builds its default security configuration. They are
     * the system properties, except that ECDH key agreement derives keys with PBKDF2: OpenSAML's default, ConcatKDF, needs
     * bcprov, which is not shipped next to BC FIPS. Setting the value here keeps it out of the JVM-wide system properties.
     */
    private static ConfigurationProperties openSamlConfigurationProperties() {
        Properties properties = new Properties(System.getProperties());
        properties.setProperty(
            DefaultSecurityConfigurationBootstrap.CONFIG_PROPERTY_ECDH_DEFAULT_KDF,
            DefaultSecurityConfigurationBootstrap.PBKDF2
        );
        return new PropertiesAdapter(properties);
    }

    private MetadataResolver createMetadataResolver(final Settings settings, final Path configPath) throws Exception {
        final AbstractMetadataResolver metadataResolver;

        final String idpMetadataUrl = settings.get(IDP_METADATA_URL);
        final String idpMetadataFile = settings.get(IDP_METADATA_FILE);
        final String idpMetadataBody = settings.get(IDP_METADATA_CONTENT);
        if (idpMetadataUrl != null) {
            metadataResolver = new SamlHTTPMetadataResolver(idpMetadataUrl, settings, configPath);
        } else if (idpMetadataFile != null) {
            metadataResolver = new SamlFilesystemMetadataResolver(idpMetadataFile, settings, configPath);
        } else if (idpMetadataBody != null) {
            metadataResolver = new DOMMetadataResolver(getMetadataDOM(idpMetadataBody));
        } else {
            throw new Exception(
                String.format("One of %s, %s or %s must be configured", IDP_METADATA_URL, IDP_METADATA_FILE, IDP_METADATA_CONTENT)
            );
        }

        metadataResolver.setId(HTTPSamlAuthenticator.class.getName() + "_" + (++resolverIdCounter));
        metadataResolver.setRequireValidMetadata(true);
        metadataResolver.setFailFastInitialization(false);
        final BasicParserPool basicParserPool = new BasicParserPool();
        basicParserPool.initialize();
        metadataResolver.setParserPool(basicParserPool);

        try {
            AccessController.doPrivilegedChecked(metadataResolver::initialize);
        } catch (Exception e) {
            if (e.getCause() instanceof ComponentInitializationException) {
                throw (ComponentInitializationException) e.getCause();
            } else {
                throw new RuntimeException(e.getCause());
            }
        }

        return metadataResolver;

    }

    private Settings createJwtAuthenticatorSettings(Settings settings) {
        Settings.Builder settingsBuilder = Settings.builder();
        Settings jwtSettings = settings.getAsSettings("jwt");

        settingsBuilder.put(jwtSettings);

        if (jwtSettings.get("roles_key") == null && settings.get("roles_key") != null) {
            settingsBuilder.put("roles_key", "roles");
        }

        if (jwtSettings.get("subject_key") == null) {
            settingsBuilder.put("subject_key", "sub");
        }

        return settingsBuilder.build();
    }

    String buildLogoutUrl(AuthCredentials authCredentials) {
        try {
            if (authCredentials == null) {
                return null;
            }

            SamlSettings samlSettings = this.saml2SettingsProvider.getCached();

            if (samlSettings.idpSingleLogoutServiceUrl() == null) {
                return null;
            }

            String nameIdClaim = this.subjectKey == null ? "sub" : "saml_ni";
            String nameId = authCredentials.getAttributes().get("attr.jwt." + nameIdClaim);
            String nameIdFormat = SamlNameIdFormat.getByShortName(authCredentials.getAttributes().get("attr.jwt.saml_nif")).getUri();
            String sessionIndex = authCredentials.getAttributes().get("attr.jwt.saml_si");

            return new SamlRequests(samlSettings, this.spSignatureAlgorithm).logoutRequestLocation(nameId, nameIdFormat, sessionIndex);

        } catch (Exception e) {
            log.error("Error while creating logout URL. Logout will be not available", e);
            return null;
        }

    }

    private void initLogoutUrl(ThreadContext threadContext, AuthCredentials authCredentials) {
        threadContext.putTransient(ConfigConstants.SSO_LOGOUT_URL, buildLogoutUrl(authCredentials));
    }

    private static Element getMetadataDOM(final String xmlString) throws XMLParserException {
        try {
            return XMLObjectProviderRegistrySupport.getParserPool().parse(new StringReader(xmlString.trim())).getDocumentElement();
        } catch (Exception e) {
            log.error("Error while parsing SAML Metadata Body {}", xmlString, e);
            throw e;
        }
    }

    class HTTPJwtAuthenticator extends AbstractHTTPJwtAuthenticator {

        public HTTPJwtAuthenticator(Settings settings, Path configPath) {
            super(settings, configPath);
        }

        @Override
        public String getType() {
            return null;
        }

        @Override
        protected KeyProvider initKeyProvider(Settings settings, Path configPath) throws Exception {
            return new KeyProvider() {

                @Override
                public JWK getKeyAfterRefresh(String kid) throws AuthenticatorUnavailableException, BadCredentialsException {
                    return authTokenProcessorHandler.getSigningKey();
                }

                @Override
                public JWK getKey(String kid) throws AuthenticatorUnavailableException, BadCredentialsException {
                    return authTokenProcessorHandler.getSigningKey();
                }
            };
        }

    }
}
