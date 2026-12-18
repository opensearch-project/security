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

package org.opensearch.security.hasher;

import java.nio.CharBuffer;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.bouncycastle.crypto.fips.FipsUnapprovedOperationError;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.core.rest.RestStatus;

import com.password4j.CompressedPBKDF2Function;
import com.password4j.HashingFunction;
import com.password4j.Password;

class PBKDF2PasswordHasher extends AbstractPasswordHasher {

    private static final Logger LOGGER = LogManager.getLogger(PBKDF2PasswordHasher.class);

    static final String DEFAULT_ADMIN_PASSWORD = "admin@OpenSearch";

    private static final int DEFAULT_SALT_LENGTH = 128;

    PBKDF2PasswordHasher(String function, int iterations, int length) {
        this.hashingFunction = CompressedPBKDF2Function.getInstance(function, iterations, length);
    }

    @Override
    public String hash(char[] password) {
        checkPasswordNotNullOrEmpty(password);
        CharBuffer passwordBuffer = CharBuffer.wrap(password);
        try {
            return Password.hash(passwordBuffer).addRandomSalt(DEFAULT_SALT_LENGTH).with(hashingFunction).getResult();
        } catch (FipsUnapprovedOperationError e) {
            // In FIPS mode BouncyCastle refuses to derive a key from a password it does not approve, currently one shorter than 112
            // bits (14 characters). Its message names the limit, so it is passed on. The Error is not attached as cause: OpenSearch
            // searches the cause chain for Errors and stops the node when it finds one.
            LOGGER.debug("Password hashing failed because BouncyCastle FIPS rejected the password for key derivation.", e);
            throw new OpenSearchSecurityException("Password was rejected in FIPS mode: " + e.getMessage() + ".", RestStatus.BAD_REQUEST);
        } finally {
            cleanup(passwordBuffer);
        }
    }

    @Override
    public boolean check(char[] password, String hash) {
        checkPasswordNotNullOrEmpty(password);
        checkHashNotNullOrEmpty(hash);
        CharBuffer passwordBuffer = CharBuffer.wrap(password);
        try {
            return Password.check(passwordBuffer, hash).with(getPBKDF2FunctionFromHash(hash));
        } catch (FipsUnapprovedOperationError e) {
            // In FIPS mode BouncyCastle refuses to derive a key from a password shorter than 112 bits (14 characters). Such a
            // password cannot match a hash created under FIPS, so the check fails like it does for a wrong password.
            LOGGER.debug("Password check failed because BouncyCastle FIPS rejected the password for key derivation.", e);
            return false;
        } finally {
            cleanup(passwordBuffer);
        }
    }

    @Override
    public String defaultAdminPassword() {
        return DEFAULT_ADMIN_PASSWORD;
    }

    private HashingFunction getPBKDF2FunctionFromHash(String hash) {
        return CompressedPBKDF2Function.getInstanceFromHash(hash);
    }
}
