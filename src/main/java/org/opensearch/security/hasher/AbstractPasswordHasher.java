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
import java.util.Arrays;

import org.opensearch.OpenSearchSecurityException;

import com.password4j.HashingFunction;

import static org.opensearch.core.common.Strings.isNullOrEmpty;

/**
 * Abstract implementation of PasswordHasher interface
 */
abstract class AbstractPasswordHasher implements PasswordHasher {

    /**
     * The hashing function used by the hasher.
     */
    HashingFunction hashingFunction;

    private volatile String dummyHash;

    /**
     * {@inheritDoc}
     * <p>
     * The dummy hash cannot be a static constant: it has to be created with the configured algorithm and parameters, because a hash of
     * another algorithm cannot be parsed by this hasher. A static hash per subclass would not do either: {@link #check(char[], String)}
     * takes the parameters from the hash, so a check against it would take as long as with the parameters it was made with, not the
     * configured ones, and the response time would tell unknown user names from known ones. It cannot be a field initializer either,
     * because that runs before the subclass sets {@link #hashingFunction}. It is created on first use, so that creating a hasher does
     * not cost an extra hash, and from a new array on each call, because {@link #hash(char[])} overwrites the password array it is
     * given. The double-checked locking lets concurrent first calls, such as a burst of logins with unknown user names right after
     * startup, wait for one hash instead of each computing its own; {@code volatile} makes the hash visible to other threads once it
     * is set.
     */
    @Override
    public String getDummyHash() {
        if (dummyHash == null) {
            synchronized (this) {
                if (dummyHash == null) {
                    dummyHash = hash(new char[] { 'd', 'u', 'm', 'm', 'y', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', 'h', 'a', 's', 'h' });
                }
            }
        }
        return dummyHash;
    }

    /**
     * {@inheritDoc}
     */
    public abstract String hash(char[] password);

    /**
     * {@inheritDoc}
     */
    public abstract boolean check(char[] password, String hash);

    /**
     * Clears the given password buffer to prevent sensitive data from being left in memory.
     *
     * @param password the CharBuffer containing the password to clear
     */
    protected void cleanup(CharBuffer password) {
        password.clear();
        char[] passwordOverwrite = new char[password.capacity()];
        Arrays.fill(passwordOverwrite, '\0');
        password.put(passwordOverwrite);
    }

    /**
     * Checks if the given password is null or empty and throws an exception if it is.
     *
     * @param password the password to check
     * @throws OpenSearchSecurityException if the password is null or empty
     */
    protected void checkPasswordNotNullOrEmpty(char[] password) {
        if (password == null || password.length == 0) {
            throw new OpenSearchSecurityException("Password cannot be empty or null");
        }
    }

    /**
     * Checks if the given hash is null or empty and throws an exception if it is.
     *
     * @param hash the hash to check
     * @throws OpenSearchSecurityException if the hash is null or empty
     */
    protected void checkHashNotNullOrEmpty(String hash) {
        if (isNullOrEmpty(hash)) {
            throw new OpenSearchSecurityException("Hash cannot be empty or null");
        }
    }

}
