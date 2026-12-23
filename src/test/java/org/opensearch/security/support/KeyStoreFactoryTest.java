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

import java.io.File;
import java.io.FileOutputStream;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.Assert.assertThrows;

public class KeyStoreFactoryTest {

    @Rule
    public TemporaryFolder tempDir = new TemporaryFolder();

    @Test
    public void createsBcfksStoreWhenBcFipsIsRegistered() throws Exception {
        final KeyStore keyStore = KeyStoreFactory.getInstance(PemKeyReader.BCFKS);

        assertThat(keyStore.getType(), equalTo(PemKeyReader.BCFKS));
    }

    @Test
    public void namesTheMissingProviderAndTheRemedyForBcfks() throws Exception {
        final KeyStoreException e = withoutBcFips(
            () -> assertThrows(KeyStoreException.class, () -> KeyStoreFactory.getInstance(PemKeyReader.BCFKS))
        );

        assertThat(e.getMessage(), containsString("Key store type [BCFKS] needs the BCFIPS security provider, which is not registered."));
        assertThat(e.getMessage(), containsString("java.security.properties"));
        assertThat(e.getCause(), notNullValue());
    }

    @Test
    public void reportsTheRemedyWhenABcfksFileIsLoaded() throws Exception {
        final File storeFile = bcfksStoreFile();

        final KeyStoreException e = withoutBcFips(
            () -> assertThrows(
                KeyStoreException.class,
                () -> PemKeyReader.loadKeyStore(storeFile.getAbsolutePath(), null, PemKeyReader.BCFKS)
            )
        );

        assertThat(e.getMessage(), containsString("needs the BCFIPS security provider"));
    }

    @Test
    public void keepsTheJdkExceptionForOtherTypes() {
        final KeyStoreException e = assertThrows(KeyStoreException.class, () -> KeyStoreFactory.getInstance("NO_SUCH_TYPE"));

        assertThat(e.getMessage(), not(containsString("BCFIPS")));
    }

    @Test
    public void restoresBcFipsAtItsPosition() throws Exception {
        final List<Provider> before = Arrays.asList(Security.getProviders());

        withoutBcFips(() -> {
            assertThat(Security.getProvider(KeyStoreFactory.BC_FIPS_PROVIDER_NAME), nullValue());
            return null;
        });

        assertThat(Arrays.asList(Security.getProviders()), equalTo(before));
    }

    /**
     * Runs {@code action} while BCFIPS is not registered, the state of a node whose own java.security file does not declare it,
     * and puts the provider back at its position afterwards.
     */
    private static <T> T withoutBcFips(final ThrowingSupplier<T> action) throws Exception {
        final Provider bcFips = Security.getProvider(KeyStoreFactory.BC_FIPS_PROVIDER_NAME);
        assertThat("the test JVM must declare BCFIPS", bcFips, notNullValue());
        final int position = Arrays.asList(Security.getProviders()).indexOf(bcFips) + 1;
        Security.removeProvider(bcFips.getName());
        try {
            return action.get();
        } finally {
            Security.insertProviderAt(bcFips, position);
        }
    }

    private File bcfksStoreFile() throws Exception {
        final File file = tempDir.newFile("store.bcfks");
        final KeyStore keyStore = KeyStoreFactory.getInstance(PemKeyReader.BCFKS);
        keyStore.load(null, null);
        try (FileOutputStream out = new FileOutputStream(file)) {
            keyStore.store(out, "a-password-of-sufficient-length".toCharArray());
        }
        return file;
    }

    @FunctionalInterface
    private interface ThrowingSupplier<T> {
        T get() throws Exception;
    }
}
