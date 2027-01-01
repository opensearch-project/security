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
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import com.google.common.collect.ImmutableList;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.ExceptionsHelper;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.service.ClusterService;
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

    final static String NO_ACCOUNT_NAME_MESSAGE = "No account name was specified in the request.";

    final static String FAILED_ACCOUNT_RETRIEVAL_MESSAGE = "The account specified could not be accessed at this time.";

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
     * @param internalUsersConfiguration The mutable snapshot validated by the caller, including its write preconditions.
     * @return InternalUserConfiguration with the new/updated user
     * @throws UserServiceException
     * @throws IOException
     */
    public SecurityDynamicConfiguration<?> createOrUpdateAccount(
        ObjectNode contentAsNode,
        SecurityDynamicConfiguration<?> internalUsersConfiguration
    ) throws IOException {

        SecurityJsonNode securityJsonNode = new SecurityJsonNode(contentAsNode);

        String accountName = securityJsonNode.get("name").asString();

        if (accountName == null || accountName.length() == 0) { // Fail if field is present but empty
            throw new UserServiceException(NO_ACCOUNT_NAME_MESSAGE);
        }

        SecurityJsonNode attributeNode = securityJsonNode.get("attributes");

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
}
