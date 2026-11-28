package org.entur.jwt.client;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.TimeUnit;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class MinimumTimeToLiveAccessTokenProviderTest extends AbstractUrlAccessTokenProviderTest {

    private static final long NOW = 1_000_000L;

    private UrlAccessTokenProvider httpProvider(long expiresIn) {
        String body = "{\"access_token\": \"x.y.z\", \"token_type\": \"Bearer\", \"expires_in\": " + expiresIn + "}";
        try {
            when(urlConnection.getInputStream()).thenReturn(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }

        return new UrlAccessTokenProvider(mockUrl, Collections.emptyMap(), Collections.emptyMap(), 15000, 15000) {
            @Override
            protected long nanoTime() {
                return 0L;
            }

            @Override
            protected long currentTimeMillis() {
                return NOW;
            }
        };
    }

    private static MinimumTimeToLiveAccessTokenProvider provider(AbstractUrlAccessTokenProvider httpProvider, long minimumTimeToLive) {
        return new MinimumTimeToLiveAccessTokenProvider(httpProvider, minimumTimeToLive) {
            @Override
            protected long currentTimeMillis() {
                return NOW;
            }
        };
    }

    @Test
    public void shouldFailWithBackoffWhenAccessTokenExpiresWithinMinimumTimeToLive() throws Exception {
        try (MinimumTimeToLiveAccessTokenProvider provider = provider(httpProvider(15), TimeUnit.SECONDS.toMillis(15))) {
            AccessTokenRetryAfterException failure = assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            assertThat(failure).hasMessageThat().contains("Access-token expires in 15 seconds, which is not more than the cache minimum time to live of 15 seconds");

            // deferred until the backoff has elapsed, i.e. no new request
            assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            verify(urlConnection, times(1)).getResponseCode();
        }
    }

    @Test
    public void shouldAcceptAccessTokenWhichOutlivesMinimumTimeToLive() throws Exception {
        try (MinimumTimeToLiveAccessTokenProvider provider = provider(httpProvider(16), TimeUnit.SECONDS.toMillis(15))) {
            assertThat(provider.getAccessToken(false).getExpires()).isEqualTo(NOW + 16_000L);
        }
    }

    @Test
    public void shouldCompareMinimumTimeToLiveWithShortenedLifetime() throws Exception {
        // 40 days is shortened to 30 days, which the cache with a minimum time to live of 31 days would not return
        try (MinimumTimeToLiveAccessTokenProvider provider = provider(httpProvider(TimeUnit.DAYS.toSeconds(40)), TimeUnit.DAYS.toMillis(31))) {
            AccessTokenRetryAfterException failure = assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            assertThat(failure).hasMessageThat().contains("Access-token expires in " + TimeUnit.DAYS.toSeconds(30) + " seconds");

            assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            verify(urlConnection, times(1)).getResponseCode();
        }
    }

    @Test
    public void shouldNotChangeTheHttpProvider() throws Exception {
        // chains built from the same HTTP provider must not affect each other
        UrlAccessTokenProvider httpProvider = httpProvider(16);
        provider(httpProvider, TimeUnit.SECONDS.toMillis(60));

        assertThat(httpProvider.getAccessToken(false).getExpires()).isEqualTo(NOW + 16_000L);
    }
}
