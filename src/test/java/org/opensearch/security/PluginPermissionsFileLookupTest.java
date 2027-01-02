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

package org.opensearch.security;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.Map;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.opensearch.security.OpenSearchSecurityPlugin.PLUGIN_PERMISSIONS_FILE;
import static org.opensearch.security.OpenSearchSecurityPlugin.findPluginPermissionsFile;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

/** Tests that a plugin's permissions file is looked up in the plugin's own jars, not in other plugins. */
public class PluginPermissionsFileLookupTest {

    private static final String TEST_PLUGIN = TestPlugin.class.getName();
    private static final String TEST_PLUGIN_PATH = TEST_PLUGIN.replace('.', '/') + ".class";

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void ignoresTheFileOfAnExtendedPlugin() throws Exception {
        try (
            URLClassLoader extended = loaderWithFile("extended");
            URLClassLoader plugin = new URLClassLoader(new URL[] { pluginDir(false) }, extended)
        ) {
            assertNotNull(plugin.getResource(PLUGIN_PERMISSIONS_FILE));
            assertNull(findPluginPermissionsFile(plugin.loadClass(TEST_PLUGIN)));
        }
    }

    @Test
    public void findsThePluginsOwnFileWhenTheExtendedPluginHasOne() throws Exception {
        try (
            URLClassLoader extended = loaderWithFile("extended");
            URLClassLoader plugin = new URLClassLoader(new URL[] { pluginDir(true) }, extended)
        ) {
            assertEquals(permissions("plugin"), read(findPluginPermissionsFile(plugin.loadClass(TEST_PLUGIN))));
        }
    }

    @Test
    public void ignoresTheFileOfAnotherPluginOnASharedClassPath() throws Exception {
        assertFindsNoFile(codeSource(pluginDir(false)));
    }

    @Test
    public void ignoresTheFileOfAnotherPluginWhenThePluginJarHasNone() throws Exception {
        assertFindsNoFile(codeSource(pluginJar(false)));
    }

    @Test
    public void findsNoFileWithoutACodeSource() throws Exception {
        assertFindsNoFile(null);
    }

    @Test
    public void findsNoFileWithoutACodeSourceLocation() throws Exception {
        assertFindsNoFile(codeSource(null));
    }

    @Test
    public void findsThePluginsOwnDirectoryFileOnASharedClassPath() throws Exception {
        assertFindsOwnFile(pluginDir(true));
    }

    @Test
    public void findsThePluginsOwnJarFileOnASharedClassPath() throws Exception {
        assertFindsOwnFile(pluginJar(true));
    }

    private void assertFindsNoFile(CodeSource codeSource) throws Exception {
        try (URLClassLoader classPath = loaderWithFile("other")) {
            assertNull(findPluginPermissionsFile(sharedClassPathPlugin(codeSource, classPath)));
        }
    }

    private void assertFindsOwnFile(URL pluginLocation) throws Exception {
        try (URLClassLoader classPath = loaderWithFile("other")) {
            URL file = findPluginPermissionsFile(sharedClassPathPlugin(codeSource(pluginLocation), classPath));
            assertEquals(permissions("plugin"), read(file));
        }
    }

    private static Class<?> sharedClassPathPlugin(CodeSource codeSource, ClassLoader classPath) throws IOException, ClassNotFoundException {
        SharedClassPathLoader shared = new SharedClassPathLoader(codeSource, classPath);
        // Shows the other plugin's file is reachable, so only the lookup itself can skip it
        assertEquals(permissions("other"), read(shared.getResource(PLUGIN_PERMISSIONS_FILE)));
        return shared.loadClass(TEST_PLUGIN);
    }

    private static CodeSource codeSource(URL location) {
        return new CodeSource(location, (Certificate[]) null);
    }

    private static String permissions(String name) {
        return "cluster_permissions: [\"" + name + "\"]\n";
    }

    private static String read(URL file) throws IOException {
        try (InputStream in = file.openStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static byte[] testPluginBytes() throws IOException {
        try (InputStream in = TestPlugin.class.getResourceAsStream("/" + TEST_PLUGIN_PATH)) {
            return in.readAllBytes();
        }
    }

    private Path dirWithFile(String name) throws IOException {
        Path dir = folder.newFolder(name).toPath();
        Files.writeString(dir.resolve(PLUGIN_PERMISSIONS_FILE), permissions(name));
        return dir;
    }

    private URLClassLoader loaderWithFile(String name) throws IOException {
        return new URLClassLoader(new URL[] { dirWithFile(name).toUri().toURL() }, null);
    }

    /** Writes the plugin class and, if {@code withFile} is set, the plugin's permissions file under {@code root}. */
    private static void writePlugin(Path root, boolean withFile) throws IOException {
        Path classFile = root.resolve(TEST_PLUGIN_PATH);
        Files.createDirectories(classFile.getParent());
        Files.write(classFile, testPluginBytes());
        if (withFile) {
            Files.writeString(root.resolve(PLUGIN_PERMISSIONS_FILE), permissions("plugin"));
        }
    }

    private URL pluginDir(boolean withFile) throws IOException {
        Path dir = folder.newFolder().toPath();
        writePlugin(dir, withFile);
        return dir.toUri().toURL();
    }

    private URL pluginJar(boolean withFile) throws IOException {
        Path jar = folder.getRoot().toPath().resolve("plugin.jar");
        try (FileSystem jarFs = FileSystems.newFileSystem(jar, Map.of("create", "true"))) {
            writePlugin(jarFs.getPath("/"), withFile);
        }
        return jar.toUri().toURL();
    }

    /** Stands in for a plugin class. */
    public static class TestPlugin {}

    /**
     * A class loader that is not a {@link URLClassLoader}, like the application class loader of a test cluster. It
     * defines the plugin class with the given code source and finds resources on a class path that holds other plugins.
     */
    private static class SharedClassPathLoader extends ClassLoader {

        private final CodeSource codeSource;

        SharedClassPathLoader(CodeSource codeSource, ClassLoader classPath) {
            super(classPath);
            this.codeSource = codeSource;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            if (!TEST_PLUGIN.equals(name)) {
                throw new ClassNotFoundException(name);
            }
            try {
                byte[] bytes = testPluginBytes();
                return defineClass(name, bytes, 0, bytes.length, new ProtectionDomain(codeSource, null));
            } catch (IOException e) {
                throw new ClassNotFoundException(name, e);
            }
        }
    }
}
