package org.entur.jwt.client;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

public class AccessTokenProviderBuilderTest {

    private AccessTokenProvider rootProvider;

    @BeforeEach
    public void setUp() throws Exception {
        rootProvider = mock(AccessTokenProvider.class);
    }

    @Test
    public void shouldCreateCachedProvider() {
        AccessTokenProvider provider = builder().cached(true).health(false).build();

        List<AccessTokenProvider> accessTokenProviders = accessTokenProviders(provider);
        assertThat(accessTokenProviders).hasSize(3);

        assertThat(accessTokenProviders.get(0)).isInstanceOf(DefaultCachedAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(1)).isInstanceOf(AccessTokenProvider.class);
        
        assertFalse(provider.supportsHealth());
    }

    @Test
    public void shouldCreateCachedProviderWithCustomValues() {
        AccessTokenProvider provider = builder().cached(10, TimeUnit.SECONDS, 15, TimeUnit.SECONDS).health(false).build();

        List<AccessTokenProvider> accessTokenProviders = accessTokenProviders(provider);
        assertThat(accessTokenProviders).hasSize(3);

        DefaultCachedAccessTokenProvider cachedAccessTokenProvider = (DefaultCachedAccessTokenProvider) accessTokenProviders.get(0);

        assertThat(cachedAccessTokenProvider.getMinimumTimeToLive()).isEqualTo(TimeUnit.SECONDS.toMillis(10));
    }

    @Test
    public void shouldCreateCachedProviderByDefault() {
        AccessTokenProvider provider = builder().build();

        assertTrue(provider.supportsHealth());

        List<AccessTokenProvider> accessTokenProviders = accessTokenProviders(provider);
        assertThat(accessTokenProviders).hasSize(4);

        assertThat(accessTokenProviders.get(0)).isInstanceOf(DefaultCachedAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(1)).isInstanceOf(DefaultAccessTokenHealthProvider.class);
        assertThat(accessTokenProviders.get(2)).isInstanceOf(RetryingAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(3)).isInstanceOf(AccessTokenProvider.class);
    }

    private List<AccessTokenProvider> accessTokenProviders(AccessTokenProvider accessTokenProvider) {
        List<AccessTokenProvider> list = new ArrayList<>();

        list.add(accessTokenProvider);

        while (accessTokenProvider instanceof BaseAccessTokenProvider) {
            BaseAccessTokenProvider baseAccessTokenProvider = (BaseAccessTokenProvider) accessTokenProvider;

            accessTokenProvider = baseAccessTokenProvider.getProvider();

            list.add(accessTokenProvider);
        }

        return list;
    }

    @Test
    public void shouldCreateRetryingProvider() {
        AccessTokenProvider provider = builder().cached(false).preemptiveCacheRefresh(false).retrying(true).health(false).build();

        List<AccessTokenProvider> accessTokenProviders = accessTokenProviders(provider);
        assertThat(accessTokenProviders).hasSize(2);

        assertThat(accessTokenProviders.get(0)).isInstanceOf(RetryingAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(1)).isInstanceOf(AccessTokenProvider.class);
    }

    @Test
    public void shouldCreateWithCustomAccessTokenProvider() {
        AccessTokenProvider customAccessTokenProvider = mock(AccessTokenProvider.class);

        AccessTokenProvider provider = new AccessTokenProviderBuilder(customAccessTokenProvider).build();

        List<AccessTokenProvider> accessTokenProviders = accessTokenProviders(provider);
        assertThat(accessTokenProviders).hasSize(4);

        assertThat(accessTokenProviders.get(accessTokenProviders.size() - 1)).isSameInstanceAs(customAccessTokenProvider);
    }

    @Test
    public void shouldCreatePreemptiveCachedProvider() {
        AccessTokenProvider provider = builder().preemptiveCacheRefresh(20, TimeUnit.SECONDS, 25, false).health(false).build();

        List<AccessTokenProvider> accessTokenProviders = accessTokenProviders(provider);
        assertThat(accessTokenProviders).hasSize(3);

        assertThat(accessTokenProviders.get(0)).isInstanceOf(PreemptiveCachedAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(1)).isInstanceOf(RetryingAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(2)).isInstanceOf(AccessTokenProvider.class);
        PreemptiveCachedAccessTokenProvider cached = (PreemptiveCachedAccessTokenProvider) provider;
        assertThat(cached.getPreemptiveErrorCooldown()).isEqualTo(15_000L);
        assertThat(cached.getEagerErrorCooldown()).isEqualTo(60_000L);
    }

    @Test
    public void shouldConfigureErrorCooldownsIndependentlyOfRefreshTimeout() throws Exception {
        try (AccessTokenProvider provider = builder().cached(10, TimeUnit.SECONDS, 15, TimeUnit.SECONDS).preemptiveErrorCooldown(2, TimeUnit.MINUTES).eagerErrorCooldown(45, TimeUnit.SECONDS).build()) {
            PreemptiveCachedAccessTokenProvider cached = (PreemptiveCachedAccessTokenProvider) provider;
            assertThat(cached.getPreemptiveErrorCooldown()).isEqualTo(120_000L);
            assertThat(cached.getEagerErrorCooldown()).isEqualTo(45_000L);
            assertThat(cached.getRefreshTimeout()).isEqualTo(15_000L);
        }
    }

    @Test
    public void shouldEnableCacheWhenPreemptiveCaching() {
        AccessTokenProvider provider = builder().cached(false).health(false).preemptiveCacheRefresh(true).build();

        List<AccessTokenProvider> accessTokenProviders = accessTokenProviders(provider);
        assertThat(accessTokenProviders).hasSize(3);

        assertThat(accessTokenProviders.get(0)).isInstanceOf(PreemptiveCachedAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(1)).isInstanceOf(RetryingAccessTokenProvider.class);
        assertThat(accessTokenProviders.get(2)).isInstanceOf(AccessTokenProvider.class);
    }

    @Test
    public void shouldAlwaysApplyTheRetryAfterFallbackToBuiltInHttpProvidersOnly() throws Exception {
        AbstractUrlAccessTokenProvider defaulted = mock(AbstractUrlAccessTokenProvider.class);
        new AccessTokenProviderBuilder(defaulted).cached(false).health(false).build();
        verify(defaulted).setRetryAfterFallbackMillis(15_000);

        AbstractUrlAccessTokenProvider configured = mock(AbstractUrlAccessTokenProvider.class);
        new AccessTokenProviderBuilder(configured).cached(false).health(false).retryAfter(2, TimeUnit.MINUTES).build();
        verify(configured).setRetryAfterFallbackMillis(120_000);

        assertThat(builder().cached(false).health(false).retryAfter(2, TimeUnit.MINUTES).build()).isNotNull();
    }

    @Test
    public void shouldCheckTheCacheMinimumTimeToLiveAboveBuiltInHttpProvidersOfEachChain() throws Exception {
        // chains built from the same HTTP provider keep their own minimum time to live
        AbstractUrlAccessTokenProvider root = mock(AbstractUrlAccessTokenProvider.class);

        AccessTokenProvider cached = new AccessTokenProviderBuilder(root).cached(10, TimeUnit.SECONDS, 15, TimeUnit.SECONDS).preemptiveCacheRefresh(false).health(false).retrying(false).build();
        AccessTokenProvider uncached = new AccessTokenProviderBuilder(root).cached(false).health(false).retrying(false).build();
        AccessTokenProvider otherCached = new AccessTokenProviderBuilder(root).cached(20, TimeUnit.SECONDS, 15, TimeUnit.SECONDS).preemptiveCacheRefresh(false).health(false).retrying(false).build();

        List<AccessTokenProvider> cachedChain = accessTokenProviders(cached);
        assertThat(cachedChain).hasSize(4);
        assertThat(cachedChain.get(0)).isInstanceOf(DefaultCachedAccessTokenProvider.class);
        assertThat(cachedChain.get(1)).isInstanceOf(ExclusiveAccessTokenProvider.class);
        assertThat(((MinimumTimeToLiveAccessTokenProvider) cachedChain.get(2)).getMinimumTimeToLive()).isEqualTo(10_000);
        assertThat(cachedChain.get(3)).isSameInstanceAs(root);

        assertThat(accessTokenProviders(uncached).stream().filter(MinimumTimeToLiveAccessTokenProvider.class::isInstance).count()).isEqualTo(0);

        assertThat(((MinimumTimeToLiveAccessTokenProvider) accessTokenProviders(otherCached).get(2)).getMinimumTimeToLive()).isEqualTo(20_000);
        assertThat(((MinimumTimeToLiveAccessTokenProvider) cachedChain.get(2)).getMinimumTimeToLive()).isEqualTo(10_000);
    }

    private AccessTokenProviderBuilder builder() {
        return new AccessTokenProviderBuilder(rootProvider);
    }
}
