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

package org.opensearch.security.support;

import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.Security;
import java.util.Locale;

/**
 * Creates every {@link KeyStore} of the plugin, so that a missing provider is reported with its remedy in one place.
 * <p>
 * The plugin does not register security providers: they come from the {@code java.security} file the JVM starts with.
 * OpenSearch generates that file and declares BCFIPS in it, unless the operator passes an own file with
 * {@code java.security.properties} in {@code OPENSEARCH_JAVA_OPTS}. Without BCFIPS, a BCFKS store cannot be created, and
 * the JDK only reports "BCFKS not found". Checkstyle rejects a direct {@code KeyStore} lookup outside this class.
 */
public final class KeyStoreFactory {

    static final String BC_FIPS_PROVIDER_NAME = "BCFIPS";

    private KeyStoreFactory() {}

    /**
     * Returns an empty, not yet loaded key store of the given type, like {@link KeyStore#getInstance(String)}.
     *
     * @param type the key store type, for example {@code PKCS12}, {@code BCFKS} or {@code PKCS11}
     * @return the key store
     * @throws KeyStoreException if no registered provider implements the type, naming the missing BCFIPS provider for BCFKS
     */
    public static KeyStore getInstance(final String type) throws KeyStoreException {
        try {
            // CS-SUPPRESS-SINGLE: RegexpSingleline The only place that creates key stores, see the class comment.
            return KeyStore.getInstance(type);
            // CS-ENFORCE-SINGLE
        } catch (final KeyStoreException e) {
            if (isBcfks(type) && Security.getProvider(BC_FIPS_PROVIDER_NAME) == null) {
                throw new KeyStoreException(
                    String.format(
                        Locale.ROOT,
                        "Key store type [%s] needs the %s security provider, which is not registered. "
                            + "Declare it in the java.security file that java.security.properties points to.",
                        type,
                        BC_FIPS_PROVIDER_NAME
                    ),
                    e
                );
            }
            throw e;
        }
    }

    private static boolean isBcfks(final String type) {
        return PemKeyReader.BCFKS.equalsIgnoreCase(type);
    }
}
