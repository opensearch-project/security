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
import java.io.OutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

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

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void ignoresTheFileOfAnExtendedPlugin() throws Exception {
        try (
            URLClassLoader extended = new URLClassLoader(new URL[] { dirWithFile("extended", "extended").toUri().toURL() }, null);
            URLClassLoader plugin = new URLClassLoader(new URL[] { pluginDir("plugin", null).toUri().toURL() }, extended)
        ) {
            // Shows the parent's file is reachable, so only the lookup itself can return null
            assertNotNull(plugin.getResource(PLUGIN_PERMISSIONS_FILE));
            assertNull(findPluginPermissionsFile(plugin.loadClass(TEST_PLUGIN)));
        }
    }

    @Test
    public void findsThePluginsOwnFileWhenTheExtendedPluginHasOne() throws Exception {
        try (
            URLClassLoader extended = new URLClassLoader(new URL[] { dirWithFile("extended", "extended").toUri().toURL() }, null);
            URLClassLoader plugin = new URLClassLoader(new URL[] { pluginDir("plugin", "plugin").toUri().toURL() }, extended)
        ) {
            assertEquals(permissions("plugin"), read(findPluginPermissionsFile(plugin.loadClass(TEST_PLUGIN))));
        }
    }

    @Test
    public void ignoresTheFileOfAnotherPluginOnASharedClassPath() throws Exception {
        try (URLClassLoader classPath = new URLClassLoader(new URL[] { dirWithFile("other", "other").toUri().toURL() }, null)) {
            SharedClassPathLoader shared = new SharedClassPathLoader(pluginDir("plugin", null).toUri().toURL(), classPath);
            // Shows the other plugin's file is reachable, so only the lookup itself can return null
            assertNotNull(shared.getResource(PLUGIN_PERMISSIONS_FILE));
            assertNull(findPluginPermissionsFile(shared.loadClass(TEST_PLUGIN)));
        }
    }

    @Test
    public void findsThePluginsOwnDirectoryFileOnASharedClassPath() throws Exception {
        try (URLClassLoader classPath = new URLClassLoader(new URL[] { dirWithFile("other", "other").toUri().toURL() }, null)) {
            SharedClassPathLoader shared = new SharedClassPathLoader(pluginDir("plugin", "plugin").toUri().toURL(), classPath);
            assertEquals(permissions("other"), read(shared.getResource(PLUGIN_PERMISSIONS_FILE)));
            assertEquals(permissions("plugin"), read(findPluginPermissionsFile(shared.loadClass(TEST_PLUGIN))));
        }
    }

    @Test
    public void findsThePluginsOwnJarFileOnASharedClassPath() throws Exception {
        try (URLClassLoader classPath = new URLClassLoader(new URL[] { dirWithFile("other", "other").toUri().toURL() }, null)) {
            SharedClassPathLoader shared = new SharedClassPathLoader(pluginJar("plugin").toUri().toURL(), classPath);
            assertEquals(permissions("plugin"), read(findPluginPermissionsFile(shared.loadClass(TEST_PLUGIN))));
        }
    }

    @Test
    public void ignoresTheFileOfAnotherPluginWhenThePluginJarHasNone() throws Exception {
        try (URLClassLoader classPath = new URLClassLoader(new URL[] { dirWithFile("other", "other").toUri().toURL() }, null)) {
            SharedClassPathLoader shared = new SharedClassPathLoader(pluginJar(null).toUri().toURL(), classPath);
            assertNotNull(shared.getResource(PLUGIN_PERMISSIONS_FILE));
            assertNull(findPluginPermissionsFile(shared.loadClass(TEST_PLUGIN)));
        }
    }

    @Test
    public void findsNoFileWithoutACodeSource() throws Exception {
        try (URLClassLoader classPath = new URLClassLoader(new URL[] { dirWithFile("other", "other").toUri().toURL() }, null)) {
            SharedClassPathLoader shared = new SharedClassPathLoader((CodeSource) null, classPath);
            assertNotNull(shared.getResource(PLUGIN_PERMISSIONS_FILE));
            assertNull(findPluginPermissionsFile(shared.loadClass(TEST_PLUGIN)));
        }
    }

    @Test
    public void findsNoFileWithoutACodeSourceLocation() throws Exception {
        try (URLClassLoader classPath = new URLClassLoader(new URL[] { dirWithFile("other", "other").toUri().toURL() }, null)) {
            SharedClassPathLoader shared = new SharedClassPathLoader(new CodeSource(null, (Certificate[]) null), classPath);
            assertNotNull(shared.getResource(PLUGIN_PERMISSIONS_FILE));
            assertNull(findPluginPermissionsFile(shared.loadClass(TEST_PLUGIN)));
        }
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
        try (InputStream in = TestPlugin.class.getResourceAsStream("/" + testPluginPath())) {
            return in.readAllBytes();
        }
    }

    private static String testPluginPath() {
        return TEST_PLUGIN.replace('.', '/') + ".class";
    }

    private Path dirWithFile(String name, String permissionsName) throws IOException {
        Path dir = folder.newFolder(name).toPath();
        Files.writeString(dir.resolve(PLUGIN_PERMISSIONS_FILE), permissions(permissionsName));
        return dir;
    }

    /** A directory that holds the plugin class and, if {@code permissionsName} is set, a permissions file. */
    private Path pluginDir(String name, String permissionsName) throws IOException {
        Path dir = permissionsName == null ? folder.newFolder(name).toPath() : dirWithFile(name, permissionsName);
        Path classFile = dir.resolve(testPluginPath());
        Files.createDirectories(classFile.getParent());
        Files.write(classFile, testPluginBytes());
        return dir;
    }

    /** A jar that holds the plugin class and, if {@code permissionsName} is set, a permissions file. */
    private Path pluginJar(String permissionsName) throws IOException {
        Path jar = folder.getRoot().toPath().resolve("plugin.jar");
        try (OutputStream out = Files.newOutputStream(jar); JarOutputStream jarOut = new JarOutputStream(out)) {
            if (permissionsName != null) {
                jarOut.putNextEntry(new JarEntry(PLUGIN_PERMISSIONS_FILE));
                jarOut.write(permissions(permissionsName).getBytes(StandardCharsets.UTF_8));
            }
            jarOut.putNextEntry(new JarEntry(testPluginPath()));
            jarOut.write(testPluginBytes());
        }
        return jar;
    }

    /** Stands in for a plugin class. */
    public static class TestPlugin {}

    /**
     * A class loader that is not a {@link URLClassLoader}, like the application class loader of a test cluster. It
     * defines the plugin class with the given code source and finds resources on a class path
     * that holds other plugins.
     */
    private static class SharedClassPathLoader extends ClassLoader {

        private final CodeSource codeSource;

        SharedClassPathLoader(URL pluginLocation, ClassLoader classPath) {
            this(new CodeSource(pluginLocation, (Certificate[]) null), classPath);
        }

        SharedClassPathLoader(CodeSource codeSource, ClassLoader classPath) {
            super(classPath);
            this.codeSource = codeSource;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!TEST_PLUGIN.equals(name)) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                Class<?> loaded = findLoadedClass(name);
                if (loaded != null) {
                    return loaded;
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
}
