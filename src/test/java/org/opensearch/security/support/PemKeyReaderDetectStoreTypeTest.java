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
import java.io.UncheckedIOException;
import java.security.KeyStore;

import com.carrotsearch.randomizedtesting.annotations.ThreadLeakFilters;
import org.apache.lucene.tests.util.LuceneTestCase;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import org.opensearch.test.BouncyCastleThreadFilter;

import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.security.ssl.util.SSLConfigConstants.DEFAULT_STORE_TYPE;

@ThreadLeakFilters(filters = { BouncyCastleThreadFilter.class })
public class PemKeyReaderDetectStoreTypeTest extends LuceneTestCase {

    @Rule
    public TemporaryFolder tempDir = new TemporaryFolder();

    @Test
    public void detectsJks() throws Exception {
        File file = storeFile("JKS");
        assertThat(PemKeyReader.extractStoreType(file.getAbsolutePath(), null), equalTo(PemKeyReader.JKS));
    }

    @Test
    public void detectsPkcs12() throws Exception {
        File file = storeFile("PKCS12");
        assertThat(PemKeyReader.extractStoreType(file.getAbsolutePath(), null), equalTo(PemKeyReader.PKCS12));
    }

    @Test
    public void detectsBcfks() throws Exception {
        File file = storeFile("BCFKS");
        assertThat(PemKeyReader.extractStoreType(file.getAbsolutePath(), null), equalTo(PemKeyReader.BCFKS));
    }

    @Test
    public void detectsJceks() throws Exception {
        File file = jceksHeaderFile();
        assertThat(PemKeyReader.extractStoreType(file.getAbsolutePath(), null), equalTo(PemKeyReader.JCEKS));
    }

    @Test
    public void explicitTypeSkipsDetection() throws Exception {
        // file content is irrelevant when type is explicitly provided
        File file = tempDir.newFile("irrelevant.bin");
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(new byte[] { 0x00, 0x01, 0x02, 0x03 });
        }
        assertThat(PemKeyReader.extractStoreType(file.getAbsolutePath(), PemKeyReader.PKCS12), equalTo(PemKeyReader.PKCS12));
    }

    @Test
    public void throwsForFileTooShort() throws Exception {
        File file = tempDir.newFile("short.bin");
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(new byte[] { 0x30, 0x00 });
        }
        assertThrows(IllegalArgumentException.class, () -> PemKeyReader.extractStoreType(file.getAbsolutePath(), null));
    }

    @Test
    public void throwsForUnknownFormat() throws Exception {
        File file = tempDir.newFile("unknown.bin");
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 });
        }
        assertThrows(IllegalArgumentException.class, () -> PemKeyReader.extractStoreType(file.getAbsolutePath(), null));
    }

    @Test
    public void throwsForNonExistentFile() {
        assertThrows(UncheckedIOException.class, () -> PemKeyReader.extractStoreType("/nonexistent/path/store.jks", null));
    }

    @Test
    public void throwsForEmptyFile() throws Exception {
        File file = tempDir.newFile("empty.bin");
        assertThrows(IllegalArgumentException.class, () -> PemKeyReader.extractStoreType(file.getAbsolutePath(), null));
    }

    @Test
    public void newEmptyStoreReturnsUsableStore() throws Exception {
        KeyStore ks = PemKeyReader.newEmptyStore();
        assertNotNull(ks);
        assertThat(ks.getType(), equalTo(DEFAULT_STORE_TYPE));
        assertThat(ks.size(), equalTo(0));
    }

    // Detection reads only the header: a JKS store starts with the magic number 0xFEEDFEED.
    File jksHeaderFile() throws Exception {
        File file = tempDir.newFile("store.jks");
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(new byte[] { (byte) 0xFE, (byte) 0xED, (byte) 0xFE, (byte) 0xED, 0x00, 0x00, 0x00, 0x02 });
        }
        return file;
    }

    // Detection reads only the header: a PKCS12 store is a SEQUENCE that starts with the INTEGER version 3.
    File pkcs12HeaderFile() throws Exception {
        File file = tempDir.newFile("store.p12");
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x03 });
        }
        return file;
    }

    // Detection reads only the header: a JCEKS store starts with the magic number 0xCECECECE.
    File jceksHeaderFile() throws Exception {
        File file = tempDir.newFile("store.jceks");
        try (FileOutputStream fos = new FileOutputStream(file)) {
            fos.write(new byte[] { (byte) 0xCE, (byte) 0xCE, (byte) 0xCE, (byte) 0xCE, 0x00, 0x00, 0x00, 0x02 });
        }
        return file;
    }

    File storeFile(String type) throws Exception {
        File file = tempDir.newFile("store." + type.toLowerCase());
        KeyStore ks = KeyStore.getInstance(type);
        ks.load(null, null);
        try (FileOutputStream fos = new FileOutputStream(file)) {
            ks.store(fos, new char[0]);
        }
        return file;
    }
}
