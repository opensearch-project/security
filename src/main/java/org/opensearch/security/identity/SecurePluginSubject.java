/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 */
package org.opensearch.security.identity;

import java.security.Principal;

import org.opensearch.common.CheckedRunnable;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.identity.NamedPrincipal;
import org.opensearch.identity.PluginSubject;
import org.opensearch.plugins.Plugin;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

public class SecurePluginSubject implements PluginSubject {
    private final ThreadPool threadPool;
    private final NamedPrincipal pluginPrincipal;
    private final User pluginUser;

    public static String getPluginPrincipalName(Plugin plugin) {
        return User.PLUGIN_USER_PREFIX + plugin.getClass().getCanonicalName();
    }

    public static String getPluginClassNameFromPrincipal(String name) {
        if (name.startsWith(User.PLUGIN_USER_PREFIX)) {
            return name.substring(User.PLUGIN_USER_PREFIX.length());
        }
        return null;
    }

    public SecurePluginSubject(ThreadPool threadPool, Settings settings, Plugin plugin) {
        super();
        this.threadPool = threadPool;
        String principal = getPluginPrincipalName(plugin);
        this.pluginPrincipal = new NamedPrincipal(principal);
        // Convention for plugin username. Prefixed with 'plugin:'. ':' is forbidden from usernames, so this
        // guarantees that a user with this username cannot be created by other means.
        this.pluginUser = new User(principal);
    }

    @Override
    public Principal getPrincipal() {
        return pluginPrincipal;
    }

    @Override
    public <E extends Exception> void runAs(CheckedRunnable<E> r) throws E {
        try (ThreadContext.StoredContext ctx = threadPool.getThreadContext().stashContext()) {
            threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, pluginUser);
            threadPool.getThreadContext().putTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT, pluginUser);
            r.run();
        }
    }

    /**
     * Tells whether a user is the user that a plugin subject set on the current thread.
     *
     * @param threadContext the thread context of the request
     * @param user the user of the request
     * @return true if the user is the user of a plugin subject
     */
    public static boolean isPluginSubject(ThreadContext threadContext, User user) {
        return user != null && user == threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT);
    }

    /**
     * Returns the user of the plugin subject that injected values replaced for the current request.
     *
     * @param threadContext the thread context of the request
     * @return the plugin subject's user, or null if no injected user replaced it
     */
    public static User replacedPluginSubject(ThreadContext threadContext) {
        final User pluginSubject = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_PLUGIN_SUBJECT);
        final User user = threadContext.getTransient(ConfigConstants.OPENDISTRO_SECURITY_USER);
        return pluginSubject != null && user != null && pluginSubject != user ? pluginSubject : null;
    }
}
