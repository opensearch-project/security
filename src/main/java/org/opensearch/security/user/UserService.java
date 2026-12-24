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

package org.opensearch.security.user;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.google.common.collect.ImmutableList;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.Randomness;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.security.DefaultObjectMapper;
import org.opensearch.security.configuration.ConfigurationRepository;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.securityconf.DynamicConfigFactory;
import org.opensearch.security.securityconf.Hashed;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.securityconf.impl.v7.InternalUserV7;
import org.opensearch.security.support.FipsMode;
import org.opensearch.security.support.SecurityIndexIdentity;
import org.opensearch.security.support.SecurityJsonNode;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.transport.client.Client;

import tools.jackson.databind.node.ObjectNode;

/**
 * This class handles user registration and operations on behalf of the Security Plugin.
 */
public class UserService {

    protected final Logger log = LogManager.getLogger(this.getClass());
    ClusterService clusterService;
    private final ConfigurationRepository configurationRepository;
    private final PasswordHasher passwordHasher;
    String securityIndex;
    Client client;

    User tokenUser;
    final static String NO_PASSWORD_OR_HASH_MESSAGE = "Please specify either 'hash' or 'password' when creating a new internal user.";
    final static String RESTRICTED_CHARACTER_USE_MESSAGE =
        "The account name must not contain ':', '*' or '?', and must not start and end with '/'.";

    final static String SERVICE_ACCOUNT_PASSWORD_MESSAGE =
        "A password cannot be provided for a service account. Failed to register service account: ";

    final static String SERVICE_ACCOUNT_HASH_MESSAGE =
        "A password hash cannot be provided for service account. Failed to register service account: ";

    final static String NO_ACCOUNT_NAME_MESSAGE = "No account name was specified in the request.";

    final static String FAILED_ACCOUNT_RETRIEVAL_MESSAGE = "The account specified could not be accessed at this time.";

    private static CType<?> getUserConfigName() {
        return CType.INTERNALUSERS;
    }

    static final List<String> RESTRICTED_FROM_USERNAME = ImmutableList.of(
        ":" // Not allowed in basic auth, see https://stackoverflow.com/a/33391003/533057
    );

    @Inject
    public UserService(
        ClusterService clusterService,
        ConfigurationRepository configurationRepository,
        PasswordHasher passwordHasher,
        Settings settings,
        Client client
    ) {
        this.clusterService = clusterService;
        this.configurationRepository = configurationRepository;
        this.passwordHasher = passwordHasher;
        this.securityIndex = new SecurityIndexIdentity(settings).getName();
        this.client = client;
    }

    /**
     * Load data for a given CType
     * @param config CType whose data is to be loaded in-memory
     * @return configuration loaded with given CType data
     */
    protected final SecurityDynamicConfiguration<?> load(final CType<?> config, boolean logComplianceEvent) {
        SecurityDynamicConfiguration<?> loaded = configurationRepository.getConfigurationsFromIndex(
            Collections.singleton(config),
            logComplianceEvent
        ).get(config).deepClone();
        return DynamicConfigFactory.addStatics(loaded);
    }

    public static Optional<String> restrictedFromUsername(final String accountName) {
        final var decodedName = URLDecoder.decode(accountName, StandardCharsets.UTF_8);
        // Role mapping "users" entries are WildcardMatcher patterns: a name that is not an exact pattern would match other users.
        if (RESTRICTED_FROM_USERNAME.stream().anyMatch(decodedName::contains) || !WildcardMatcher.isExactPattern(decodedName)) {
            return Optional.of(RESTRICTED_CHARACTER_USE_MESSAGE);
        }
        return Optional.empty();
    }

    /**
     * This function will handle the creation or update of a user account.
     *
     * @param contentAsNode An object node of different account configurations.
     * @return InternalUserConfiguration with the new/updated user
     * @throws UserServiceException
     * @throws IOException
     */
    public SecurityDynamicConfiguration<?> createOrUpdateAccount(ObjectNode contentAsNode) throws IOException {

        SecurityJsonNode securityJsonNode = new SecurityJsonNode(contentAsNode);

        final SecurityDynamicConfiguration<?> internalUsersConfiguration = load(getUserConfigName(), false);
        String accountName = securityJsonNode.get("name").asString();

        if (accountName == null || accountName.length() == 0) { // Fail if field is present but empty
            throw new UserServiceException(NO_ACCOUNT_NAME_MESSAGE);
        }

        SecurityJsonNode attributeNode = securityJsonNode.get("attributes");

        if (isServiceAccount(securityJsonNode)) {
            verifyServiceAccount(securityJsonNode, accountName, null);
            contentAsNode.put("hash", generateServiceAccountHash());
            contentAsNode.put("service", "true");
        } else {
            contentAsNode.put("service", "false");
        }

        securityJsonNode = new SecurityJsonNode(contentAsNode);
        final var foundRestrictedContents = restrictedFromUsername(accountName);
        if (foundRestrictedContents.isPresent()) {
            throw new UserServiceException(foundRestrictedContents.get());
        }

        // if password is set, it takes precedence over hash
        final String plainTextPassword = securityJsonNode.get("password").asString();
        final String origHash = securityJsonNode.get("hash").asString();
        if (plainTextPassword != null && plainTextPassword.length() > 0) {
            contentAsNode.remove("password");
            contentAsNode.put("hash", passwordHasher.hash(plainTextPassword.toCharArray()));
        } else if (origHash != null && origHash.length() > 0) {
            contentAsNode.remove("password");
        } else if (plainTextPassword != null && plainTextPassword.isEmpty() && origHash == null) {
            contentAsNode.remove("password");
        }

        if (!attributeNode.get("enabled").isNull()) {
            contentAsNode.put("enabled", securityJsonNode.get("enabled").asString());
        }

        final boolean userExisted = internalUsersConfiguration.exists(accountName);

        // sanity checks, hash is mandatory for newly created users
        if (!userExisted && securityJsonNode.get("hash").asString() == null) {
            throw new UserServiceException(NO_PASSWORD_OR_HASH_MESSAGE);
        }

        // for existing users, hash is optional
        if (userExisted && securityJsonNode.get("hash").asString() == null) {
            // sanity check, this should usually not happen
            final String hash = ((Hashed) internalUsersConfiguration.getCEntry(accountName)).getHash();
            if (hash == null || hash.length() == 0) {
                throw new UserServiceException(
                    "Existing user " + accountName + " has no password, and no new password or hash was specified."
                );
            }
            contentAsNode.put("hash", hash);
        }

        internalUsersConfiguration.remove(accountName);
        contentAsNode.remove("name");

        internalUsersConfiguration.putCObject(
            accountName,
            DefaultObjectMapper.readTree(contentAsNode, internalUsersConfiguration.getImplementingClass())
        );
        return internalUsersConfiguration;
    }

    /**
     * Applies the service account rules of {@link #createOrUpdateAccount(ObjectNode)} to an account changed by a PATCH request.
     * The patch cannot set a password or a new hash on a service account, and an account that becomes a service account gets a
     * generated hash, as with PUT.
     *
     * @param patchedAccount the account content after the patch, updated in place
     * @param accountName the account name
     * @param internalUsers the internal users configuration before the patch
     * @throws UserServiceException if the patch sets a password or a new hash on a service account
     */
    public void applyServiceAccountRulesToPatch(
        final ObjectNode patchedAccount,
        final String accountName,
        final SecurityDynamicConfiguration<?> internalUsers
    ) {
        final SecurityJsonNode securityJsonNode = new SecurityJsonNode(patchedAccount);
        if (!isServiceAccount(securityJsonNode)) {
            return;
        }
        final InternalUserV7 existingAccount = (InternalUserV7) internalUsers.getCEntry(accountName);
        // The patched content always carries the stored hash, so only a hash that differs from it was provided by the request.
        verifyServiceAccount(securityJsonNode, accountName, existingAccount == null ? null : existingAccount.getHash());
        // PATCH keeps the hash of an existing service account; only an account that becomes one gets a generated hash.
        if (existingAccount == null || !isServiceAccount(existingAccount.getAttributes())) {
            patchedAccount.put("hash", generateServiceAccountHash());
        }
    }

    private static boolean isServiceAccount(final SecurityJsonNode account) {
        return "true".equalsIgnoreCase(account.get("attributes").get("service").asString());
    }

    private static boolean isServiceAccount(final Map<String, String> attributes) {
        return attributes != null && "true".equalsIgnoreCase(attributes.get("service"));
    }

    private String generateServiceAccountHash() {
        final char[] password = generatePassword();
        try {
            return passwordHasher.hash(password);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /** Rejects a password, or a hash other than {@code allowedHash}, on a service account; {@code allowedHash} may be null. */
    private void verifyServiceAccount(SecurityJsonNode securityJsonNode, String accountName, String allowedHash) {

        final String plainTextPassword = securityJsonNode.get("password").asString();
        final String origHash = securityJsonNode.get("hash").asString();

        if (plainTextPassword != null && plainTextPassword.length() > 0) {
            throw new UserServiceException(SERVICE_ACCOUNT_PASSWORD_MESSAGE + accountName);
        }

        if (origHash != null && origHash.length() > 0 && !origHash.equals(allowedHash)) {
            throw new UserServiceException(SERVICE_ACCOUNT_HASH_MESSAGE + accountName);
        }
    }

    private static final String LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS = "0123456789";
    private static final String ALL_CHARS = LOWERCASE + UPPERCASE + DIGITS;

    /**
     * Generate a random password with 1+ lowercase, 1+ uppercase, 1+ digit. Under FIPS the length is 20-27
     * characters (≥119 bits over the 62-char alphabet, exceeding the FIPS 112-bit requirement); otherwise 8-15.
     * Uses {@link Randomness#createSecure()}, which resolves to the FIPS-approved SP 800-90A DRBG when FIPS is
     * enabled. The returned {@code char[]} must be zeroed by the caller after use.
     *
     * @return A generated service-account password.
     */
    public static char[] generatePassword() {
        final SecureRandom random = Randomness.createSecure();
        final int base = FipsMode.isEnabled() ? 20 : 8;
        int length = random.nextInt(8) + base; // FIPS: 20-27 chars (≥119 bits); otherwise: 8-15 chars
        char[] password = new char[length];

        // Guarantee at least one of each required type
        password[0] = LOWERCASE.charAt(random.nextInt(LOWERCASE.length()));
        password[1] = UPPERCASE.charAt(random.nextInt(UPPERCASE.length()));
        password[2] = DIGITS.charAt(random.nextInt(DIGITS.length()));

        // Fill remaining with random chars from all pools
        for (int i = 3; i < length; i++) {
            password[i] = ALL_CHARS.charAt(random.nextInt(ALL_CHARS.length()));
        }

        // Shuffle to avoid predictable positions
        for (int i = length - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            char tmp = password[i];
            password[i] = password[j];
            password[j] = tmp;
        }

        return password;
    }

    public static void saveAndUpdateConfigs(
        final String indexName,
        final Client client,
        final CType<?> cType,
        final SecurityDynamicConfiguration<?> configuration
    ) {
        final IndexRequest ir = new IndexRequest(indexName);
        final String id = cType.toLCString();

        configuration.removeStatic();

        try {
            client.index(
                ir.id(id)
                    .setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE)
                    .setIfSeqNo(configuration.getSeqNo())
                    .setIfPrimaryTerm(configuration.getPrimaryTerm())
                    .source(id, XContentHelper.toXContent(configuration, XContentType.JSON, false))
            );
        } catch (IOException e) {
            throw ExceptionsHelper.convertToOpenSearchException(e);
        }
    }

    /**
     * Removes accounts that are not of the requested type from the SecurityDynamicConfiguration object passed.
     *
     * Accounts with the 'service' attribute set to true, are considered of type 'service'.
     * Accounts with the 'service' attribute set to false or without the 'service' attribute, are considered of type 'internal'.
     *
     * @param configuration SecurityDynamicConfiguration object containing all accounts
     * @param requestedAccountType The type of account to be kept. Should be "service" or "internal"
     *
     */
    public void includeAccountsIfType(SecurityDynamicConfiguration<?> configuration, UserFilterType requestedAccountType) {
        if (requestedAccountType != UserFilterType.INTERNAL && requestedAccountType != UserFilterType.SERVICE) {
            return;
        }
        List<String> toBeRemoved = new ArrayList<>();

        if (requestedAccountType == UserFilterType.SERVICE) {
            accountsToRemoveFromConfiguration(configuration, toBeRemoved, false);
        } else if (requestedAccountType == UserFilterType.INTERNAL) {
            accountsToRemoveFromConfiguration(configuration, toBeRemoved, true);
        }
        configuration.remove(toBeRemoved);
    }

    private void accountsToRemoveFromConfiguration(
        SecurityDynamicConfiguration<?> configuration,
        List<String> toBeRemoved,
        boolean isServiceAccountRequested
    ) {
        for (Map.Entry<String, ?> entry : configuration.getCEntries().entrySet()) {
            final InternalUserV7 internalUserEntry = (InternalUserV7) entry.getValue();
            final String accountName = entry.getKey();
            if (isServiceAccount(internalUserEntry.getAttributes()) == isServiceAccountRequested) {
                toBeRemoved.add(accountName);
            }
        }
    }
}
