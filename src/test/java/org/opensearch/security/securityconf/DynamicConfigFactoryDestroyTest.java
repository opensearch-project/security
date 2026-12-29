/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.securityconf;

import java.lang.ref.WeakReference;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CopyOnWriteArraySet;

import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.security.action.apitokens.ApiTokenRepository;
import org.opensearch.security.auth.AuthFailureListener;
import org.opensearch.security.auth.AuthenticationBackend;
import org.opensearch.security.auth.AuthenticationContext;
import org.opensearch.security.auth.AuthorizationBackend;
import org.opensearch.security.auth.Destroyable;
import org.opensearch.security.auth.HTTPAuthenticator;
import org.opensearch.security.auth.internal.PasswordVerificationThrottle;
import org.opensearch.security.authtoken.jwt.OnBehalfOfKeys;
import org.opensearch.security.configuration.ClusterInfoHolder;
import org.opensearch.security.configuration.ConfigurationMap;
import org.opensearch.security.configuration.ConfigurationRepository;
import org.opensearch.security.filter.SecurityRequest;
import org.opensearch.security.filter.SecurityResponse;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.securityconf.impl.SecurityDynamicConfiguration;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.HostAndCidrMatcher;
import org.opensearch.security.user.AuthCredentials;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import org.greenrobot.eventbus.Subscribe;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.when;

/**
 * Components that hold resources (SAML metadata resolvers, LDAP connection pools, ...) must be destroyed when the
 * security configuration is reloaded and a new {@link DynamicConfigModel} replaces the previous one.
 */
public class DynamicConfigFactoryDestroyTest {

    /** Every component created by the tracking classes below, in creation order. */
    static final List<Tracked> CREATED = new CopyOnWriteArrayList<>();
    /** Slots whose destroy() throws after counting the call. */
    static final Set<String> FAILING_SLOTS = new CopyOnWriteArraySet<>();

    static class Tracked implements Destroyable {
        final String slot;
        volatile int destroyCount;

        Tracked(final String slot) {
            this.slot = slot;
            CREATED.add(this);
        }

        @Override
        public void destroy() {
            destroyCount++;
            if (FAILING_SLOTS.contains(slot)) {
                throw new IllegalStateException("destroy failed for " + slot);
            }
        }

        public String getType() {
            return slot;
        }
    }

    public static class TrackingHttpAuthenticator extends Tracked implements HTTPAuthenticator {
        public TrackingHttpAuthenticator(final Settings settings, final Path configPath) {
            super("http_authenticator");
        }

        @Override
        public AuthCredentials extractCredentials(final SecurityRequest request, final ThreadContext context) {
            return null;
        }

        @Override
        public Optional<SecurityResponse> reRequestAuthentication(final SecurityRequest request, final AuthCredentials credentials) {
            return Optional.empty();
        }
    }

    public static class TrackingAuthenticationBackend extends Tracked implements AuthenticationBackend {
        public TrackingAuthenticationBackend(final Settings settings, final Path configPath) {
            super("authentication_backend");
        }

        @Override
        public User authenticate(final AuthenticationContext context) {
            return null;
        }
    }

    public static class TrackingAuthorizationBackend extends Tracked implements AuthorizationBackend {
        public TrackingAuthorizationBackend(final Settings settings, final Path configPath) {
            super("authorization_backend");
        }

        @Override
        public User addRoles(final User user, final AuthenticationContext context) {
            return user;
        }
    }

    public static class TrackingAuthFailureListener extends Tracked implements AuthFailureListener {
        public TrackingAuthFailureListener(final Settings settings, final Path configPath) {
            super("auth_failure_listener");
        }

        @Override
        public void onAuthFailure(final InetAddress remoteAddress, final AuthCredentials authCredentials, final Object request) {}

        @Override
        public HostAndCidrMatcher getIgnoreHostsMatcher() {
            return null;
        }
    }

    /** Records how many components were already destroyed when subscribers learn about a new model. */
    public static class ModelSubscriber {
        final List<Long> destroyedWhenNotified = new CopyOnWriteArrayList<>();
        volatile DynamicConfigModel current;

        @Subscribe
        public void onDynamicConfigModelChanged(final DynamicConfigModel dcm) {
            destroyedWhenNotified.add(CREATED.stream().filter(c -> c.destroyCount > 0).count());
            current = dcm;
        }
    }

    private static final String CONFIG_TEMPLATE = """
        {
          "_meta": {"type": "config", "config_version": 2},
          "config": {"dynamic": {
            "authc": {"tracking_domain": {
              "http_enabled": true, "order": 1,
              "http_authenticator": {"type": "%s", "challenge": false, "config": {}},
              "authentication_backend": {"type": "%s"}
            }},
            "authz": {"tracking_authz": {
              "http_enabled": true,
              "authorization_backend": {"type": "%s"}
            }},
            "auth_failure_listeners": {"tracking_listener": {"type": "%s"}%s}
          }}
        }
        """;

    // Reloads that only change roles or role mappings rebuild every component too (#6814)
    private static final ConfigurationMap CONFIG_LOADED = ConfigurationMap.of(SecurityDynamicConfiguration.empty(CType.CONFIG));
    private static final ConfigurationMap ROLES_RELOADED = ConfigurationMap.of(SecurityDynamicConfiguration.empty(CType.ROLES));
    private static final ConfigurationMap ROLESMAPPING_RELOADED = ConfigurationMap.of(
        SecurityDynamicConfiguration.empty(CType.ROLESMAPPING)
    );

    private ConfigurationRepository cr;
    private ThreadPool threadPool;
    private DynamicConfigFactory factory;
    private final List<Runnable> scheduledDestroys = new ArrayList<>();

    @Before
    public void setUp() throws Exception {
        CREATED.clear();
        FAILING_SLOTS.clear();
        scheduledDestroys.clear();

        cr = mock(ConfigurationRepository.class);
        for (CType<?> ctype : List.of(
            CType.ACTIONGROUPS,
            CType.INTERNALUSERS,
            CType.ROLES,
            CType.ROLESMAPPING,
            CType.TENANTS,
            CType.NODESDN,
            CType.ALLOWLIST,
            CType.AUDIT
        )) {
            stubEmpty(ctype);
        }
        useConfig("");

        threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        doAnswer(invocation -> {
            scheduledDestroys.add(invocation.getArgument(0));
            return null;
        }).when(threadPool)
            .schedule(any(Runnable.class), eq(DynamicConfigFactory.DESTROY_REPLACED_MODEL_DELAY), eq(ThreadPool.Names.GENERIC));

        factory = new DynamicConfigFactory(
            cr,
            Settings.builder().put(ConfigConstants.SECURITY_UNSUPPORTED_LOAD_STATIC_RESOURCES, false).build(),
            Path.of("."),
            mock(Client.class),
            threadPool,
            mock(ClusterInfoHolder.class),
            mock(PasswordHasher.class),
            mock(PasswordVerificationThrottle.class),
            mock(ApiTokenRepository.class),
            new OnBehalfOfKeys(null, null),
            new DynamicConfigSecrets(Settings.EMPTY)
        );
    }

    private <T> void stubEmpty(final CType<T> ctype) {
        when(cr.getConfiguration(ctype)).thenReturn(SecurityDynamicConfiguration.empty(ctype));
    }

    private void useConfig(final String extraFailureListeners) throws Exception {
        useConfig(TrackingHttpAuthenticator.class.getName(), extraFailureListeners);
    }

    private void useConfig(final String httpAuthenticatorType, final String extraFailureListeners) throws Exception {
        final String json = String.format(
            CONFIG_TEMPLATE,
            httpAuthenticatorType,
            TrackingAuthenticationBackend.class.getName(),
            TrackingAuthorizationBackend.class.getName(),
            TrackingAuthFailureListener.class.getName(),
            extraFailureListeners
        );
        when(cr.getConfiguration(CType.CONFIG)).thenReturn(SecurityDynamicConfiguration.fromJson(json, CType.CONFIG, 2, 0, 0));
    }

    private static List<Tracked> createdByLoad(final int load) {
        // Each successful load creates one component per slot (4 slots)
        return CREATED.subList(4 * (load - 1), 4 * load);
    }

    private static List<Integer> destroyCounts(final List<Tracked> components) {
        return components.stream().map(c -> c.destroyCount).toList();
    }

    private void runScheduledDestroys() {
        scheduledDestroys.forEach(Runnable::run);
        scheduledDestroys.clear();
    }

    @Test
    public void firstLoadCreatesEverySlotAndDestroysNothing() {
        factory.onChange(ConfigurationMap.EMPTY);

        assertThat(
            CREATED.stream().map(c -> c.slot).toList(),
            containsInAnyOrder("http_authenticator", "authentication_backend", "authorization_backend", "auth_failure_listener")
        );
        assertThat(scheduledDestroys, empty());
        assertThat(destroyCounts(CREATED), everyItem(equalTo(0)));
    }

    @Test
    public void reloadDestroysEveryComponentOfThePreviousModelAfterTheDelay() {
        factory.onChange(CONFIG_LOADED);
        factory.onChange(ROLES_RELOADED);

        assertThat(CREATED, hasSize(8));
        assertThat("nothing is destroyed before the delay", destroyCounts(CREATED), everyItem(equalTo(0)));
        assertThat(scheduledDestroys, hasSize(1));

        runScheduledDestroys();

        assertThat("components of the replaced model", destroyCounts(createdByLoad(1)), everyItem(equalTo(1)));
        assertThat("components of the active model", destroyCounts(createdByLoad(2)), everyItem(equalTo(0)));

        factory.onChange(ROLESMAPPING_RELOADED);
        runScheduledDestroys();

        assertThat("each replaced model is destroyed once", destroyCounts(createdByLoad(1)), everyItem(equalTo(1)));
        assertThat(destroyCounts(createdByLoad(2)), everyItem(equalTo(1)));
        assertThat(destroyCounts(createdByLoad(3)), everyItem(equalTo(0)));
    }

    @Test
    public void previousModelCanBeGarbageCollectedAfterTheDelayedDestroy() throws Exception {
        final ModelSubscriber subscriber = new ModelSubscriber();
        factory.registerDCFListener(subscriber);
        factory.onChange(CONFIG_LOADED);
        final WeakReference<DynamicConfigModel> previous = new WeakReference<>(subscriber.current);

        factory.onChange(ROLES_RELOADED);
        runScheduledDestroys();
        // The mocked thread pool keeps the arguments of its calls, including the scheduled task; a real one drops the task once it ran
        reset(threadPool);
        for (int i = 0; i < 50 && previous.get() != null; i++) {
            System.gc();
            Thread.sleep(20);
        }

        // Nothing else keeps the previous configuration, so its memory (for example parsed SAML metadata) is freed
        assertThat(previous.get(), nullValue());
    }

    @Test
    public void subscribersReceiveTheNewModelBeforeAnythingIsDestroyed() {
        final ModelSubscriber subscriber = new ModelSubscriber();
        factory.registerDCFListener(subscriber);

        factory.onChange(ConfigurationMap.EMPTY);
        factory.onChange(ConfigurationMap.EMPTY);
        runScheduledDestroys();

        assertThat(subscriber.destroyedWhenNotified, contains(0L, 0L));
        assertThat(destroyCounts(createdByLoad(1)), everyItem(equalTo(1)));
    }

    @Test
    public void replacedModelIsDestroyedImmediatelyWhenTheThreadPoolRejectsTheTask() {
        // What ThreadPool.schedule throws once the node is shutting down
        doThrow(new OpenSearchRejectedExecutionException("rejected", true)).when(threadPool)
            .schedule(any(Runnable.class), any(TimeValue.class), any(String.class));

        factory.onChange(ConfigurationMap.EMPTY);
        factory.onChange(ConfigurationMap.EMPTY);

        assertThat(destroyCounts(createdByLoad(1)), everyItem(equalTo(1)));
        assertThat(destroyCounts(createdByLoad(2)), everyItem(equalTo(0)));
    }

    @Test
    public void failedReloadDestroysItsOwnComponentsAndKeepsThePreviousModel() throws Exception {
        factory.onChange(ConfigurationMap.EMPTY);

        useConfig(", \"broken\": {\"type\": \"does.not.Exist\"}");
        assertThrows(RuntimeException.class, () -> factory.onChange(ConfigurationMap.EMPTY));

        assertThat("the model in use is not replaced", destroyCounts(createdByLoad(1)), everyItem(equalTo(0)));
        assertThat(scheduledDestroys, empty());
        // The listener map has no defined order, so "tracking_listener" may or may not be created before "broken" fails
        final List<Tracked> createdByFailedLoad = CREATED.subList(4, CREATED.size());
        assertThat(createdByFailedLoad.size(), greaterThanOrEqualTo(3));
        assertThat("components of the model that could not be built", destroyCounts(createdByFailedLoad), everyItem(equalTo(1)));
    }

    @Test
    public void backendOfAnAuthDomainWhoseAuthenticatorFailsIsDestroyedWithItsModel() throws Exception {
        useConfig("does.not.Exist", "");

        factory.onChange(ConfigurationMap.EMPTY);
        final List<Tracked> firstBackends = CREATED.stream().filter(c -> c.slot.equals("authentication_backend")).toList();
        assertThat("the auth domain fails, but its backend was created", firstBackends, hasSize(1));

        factory.onChange(ConfigurationMap.EMPTY);
        runScheduledDestroys();

        assertThat(destroyCounts(firstBackends), contains(1));
    }

    @Test
    public void aFailingComponentDoesNotStopTheOthersFromBeingDestroyed() {
        FAILING_SLOTS.add("http_authenticator");

        factory.onChange(ConfigurationMap.EMPTY);
        factory.onChange(ConfigurationMap.EMPTY);
        runScheduledDestroys();

        assertThat(destroyCounts(createdByLoad(1)), everyItem(equalTo(1)));
        assertThat(destroyCounts(createdByLoad(2)), everyItem(equalTo(0)));
    }
}
