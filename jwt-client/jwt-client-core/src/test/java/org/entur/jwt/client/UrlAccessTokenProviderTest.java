package org.entur.jwt.client;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.TimeUnit;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.when;

public class UrlAccessTokenProviderTest extends AbstractUrlAccessTokenProviderTest {

    @Test
    public void shouldFailHealthCheck() throws Exception {
        try (UrlAccessTokenProvider urlProvider = new UrlAccessTokenProvider(new URL("https://localhost"), Collections.emptyMap(), Collections.emptyMap(), 15000, 15000)) {

            assertThrows(AccessTokenHealthNotSupportedException.class, () -> {
                urlProvider.getHealth(false);
            });
        }
    }

    private AccessTokenProvider providerForResource(String resource) throws Exception {
        when(urlConnection.getInputStream()).thenReturn(getClass().getResourceAsStream(resource));

        return new DefaultAccessTokenHealthProvider(new UrlAccessTokenProvider(new URL("mock://localhost"), Collections.emptyMap(), Collections.emptyMap(), 15000, 15000) {
            @Override
            protected long nanoTime() {
                return 0L;
            }
        });
    }

    @Test
    public void shouldReturnAccessToken() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");

        AccessToken accessToken = provider.getAccessToken(false);
        assertNotNull(accessToken);
        assertNotNull(accessToken.getType());
        assertNotNull(accessToken.getValue());
        assertTrue(accessToken.isValid(0));
    }

    @Test
    public void shouldFailToLoadSingleWhenUrlHasNothing() throws Exception {

        AccessTokenProvider provider = providerForResource("/");

        assertThrows(AccessTokenException.class, () -> {
            provider.getAccessToken(false);
        });
    }

    @Test
    public void shouldThrowAccessTokenExceptionOnUnknownStatusCode() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(999);
        assertThrows(AccessTokenException.class, () -> {
            provider.getAccessToken(false);
        });
    }

    @Test
    public void shouldAcceptOther2xxAndParseTheBody() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(201);

        AccessToken accessToken = provider.getAccessToken(false);

        assertNotNull(accessToken);
        assertNotNull(accessToken.getValue());
    }

    @Test
    public void shouldAttachHttpExceptionWhenIssueIsRejected() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(401);

        AccessTokenException failure = assertThrows(AccessTokenException.class, () -> provider.getAccessToken(false));

        assertThat(failure).isNotInstanceOf(AccessTokenUnavailableException.class);
        assertThat(failure.getCause()).isInstanceOf(IOException.class);
        assertThat(failure.getCause()).hasMessageThat().contains("401");
        assertThat(failure.getCause()).hasMessageThat().contains("mock://localhost");
    }

    @ParameterizedTest
    @ValueSource(ints = {429, 503})
    public void shouldAttachHttpExceptionWhenIssueIsThrottled(int status) throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(status);

        AccessTokenUnavailableException failure = assertThrows(AccessTokenUnavailableException.class, () -> provider.getAccessToken(false));

        assertThat(failure.getCause()).isInstanceOf(IOException.class);
        assertThat(failure.getCause()).hasMessageThat().contains(Integer.toString(status));
    }

    @Test
    public void shouldThrowUnavailableAccessTokenExceptionOnHttp503() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(503);
        assertThrows(AccessTokenUnavailableException.class, () -> {
            provider.getAccessToken(false);
        });
    }

    @Test
    public void shouldThrowAccessTokenUnavailableExceptionOnHttp429() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(429);
        assertThrows(AccessTokenUnavailableException.class, () -> {
            provider.getAccessToken(false);
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {429, 503})
    public void shouldHonorRetryAfterWithoutIssuingAnImmediateRetry(int status) throws Exception {
        AccessTokenProvider provider = new RetryingAccessTokenProvider(providerForResource("/auth0ClientCredentialsResponse.json"));
        when(urlConnection.getResponseCode()).thenReturn(status);
        when(urlConnection.getHeaderField("Retry-After")).thenReturn("120");
        AccessTokenRetryAfterException failure = assertThrows(AccessTokenRetryAfterException.class,
                () -> provider.getAccessToken(false));
        assertThat(failure.getRetryAfterDeadlineNanos()).isEqualTo(TimeUnit.SECONDS.toNanos(120));
        assertThat(failure.getHeaders()).containsExactly("Retry-After", "120");
        AccessTokenRetryAfterException rejected = assertThrows(AccessTokenRetryAfterException.class,
                () -> provider.getAccessToken(true));
        assertThat(rejected.getRetryAfterDeadlineNanos()).isEqualTo(failure.getRetryAfterDeadlineNanos());
        verify(urlConnection, times(1)).getResponseCode();
        verify(urlConnection, times(1)).disconnect();
    }

    @Test
    public void shouldConvertRateLimitResetTimestampToRetryAfterDelay() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(429);
        when(urlConnection.getHeaderField("X-RateLimit-Reset")).thenReturn(Long.toString(System.currentTimeMillis() / 1000 + 3600));
        AccessTokenRetryAfterException failure = assertThrows(AccessTokenRetryAfterException.class,
                () -> provider.getAccessToken(false));
        assertThat(failure.getRetryAfterDeadlineNanos()).isAtMost(TimeUnit.SECONDS.toNanos(3600));
        assertThat(failure.getRetryAfterDeadlineNanos()).isGreaterThan(TimeUnit.SECONDS.toNanos(3500));
        assertThat(failure.getHeaders()).containsKey("X-RateLimit-Reset");
    }

    @Test
    public void shouldDisconnectAfterAccessToken() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");

        assertNotNull(provider.getAccessToken(false));

        verify(urlConnection).disconnect();
    }

    @Test
    public void shouldDisconnectOnHttp401() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(401);

        AccessTokenException e = assertThrows(AccessTokenException.class, () -> {
            provider.getAccessToken(false);
        });
        assertThat(e).isNotInstanceOf(AccessTokenUnavailableException.class);

        // i.e. release the error stream and the underlying socket
        verify(urlConnection).disconnect();
    }

    @Test
    public void shouldDisconnectOnHttp503() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        when(urlConnection.getResponseCode()).thenReturn(503);

        assertThrows(AccessTokenUnavailableException.class, () -> {
            provider.getAccessToken(false);
        });

        verify(urlConnection).disconnect();
    }

    @Test
    public void shouldDisconnectWhenRequestFails() throws Exception {
        AccessTokenProvider provider = providerForResource("/auth0ClientCredentialsResponse.json");
        doThrow(new SocketTimeoutException("Read timed out")).when(urlConnection).getResponseCode();

        assertThrows(AccessTokenUnavailableException.class, () -> {
            provider.getAccessToken(false);
        });

        verify(urlConnection).disconnect();
    }

    @Test
    public void shouldFailWithNegativeConnectTimeout() throws MalformedURLException {
        assertThrows(IllegalArgumentException.class, () -> {
            new UrlAccessTokenProvider(new URL("https://localhost"), Collections.emptyMap(), Collections.emptyMap(), -1, 15000);
        });
    }

    @Test
    public void shouldFailWithNegativeReadTimeout() throws MalformedURLException {
        assertThrows(IllegalArgumentException.class, () -> {
            new UrlAccessTokenProvider(new URL("https://localhost"), Collections.emptyMap(), Collections.emptyMap(), 15000, -1);
        });
    }

    @Test
    public void shouldFailWithAccessTokenUnavailableExceptionWhenUnparsableEntity() throws Exception {
        when(urlConnection.getInputStream()).thenReturn(new ByteArrayInputStream("{unaparsable}".getBytes(StandardCharsets.UTF_8)));

        try (DefaultAccessTokenHealthProvider provider = new DefaultAccessTokenHealthProvider(new UrlAccessTokenProvider(new URL("mock://localhost"), Collections.emptyMap(), Collections.emptyMap(), 15000, 15000))) {

            assertThrows(AccessTokenUnavailableException.class, () -> {
                provider.getAccessToken(false);
            });
        }
    }

    @Test
    public void shouldFailWithAccessTokenUnavailableExceptionWhenEmptyEntity() throws Exception {
        try (UrlAccessTokenProvider provider = new UrlAccessTokenProvider(mockUrl, Collections.emptyMap(), Collections.emptyMap(), 15000, 15000)) {
            // i.e. some HTTP clients return null for an empty response body
            assertThrows(AccessTokenUnavailableException.class, () -> {
                provider.validate(null);
            });
        }
    }

    private UrlAccessTokenProvider providerForExpiresIn(long expiresIn) throws Exception {
        String body = "{\"access_token\": \"x.y.z\", \"token_type\": \"Bearer\", \"expires_in\": " + expiresIn + "}";
        when(urlConnection.getInputStream()).thenReturn(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));

        return new UrlAccessTokenProvider(mockUrl, Collections.emptyMap(), Collections.emptyMap(), 15000, 15000) {
            @Override
            protected long nanoTime() {
                return 0L;
            }

            @Override
            protected long currentTimeMillis() {
                return 1_000_000L;
            }
        };
    }

    @ParameterizedTest
    @ValueSource(longs = {0, -1})
    public void shouldFailWithBackoffWhenExpiresInIsNotPositive(long expiresIn) throws Exception {
        try (UrlAccessTokenProvider provider = providerForExpiresIn(expiresIn)) {
            AccessTokenRetryAfterException failure = assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            assertThat(failure).hasMessageThat().contains("Expires-in must be positive");

            // deferred until the backoff has elapsed, i.e. no new request
            assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            verify(urlConnection, times(1)).getResponseCode();
        }
    }

    @Test
    public void shouldFailWithBackoffWhenAccessTokenExpiresWithinCacheMinimumTimeToLive() throws Exception {
        try (UrlAccessTokenProvider provider = providerForExpiresIn(15)) {
            provider.setCacheMinimumTimeToLive(TimeUnit.SECONDS.toMillis(15));

            AccessTokenRetryAfterException failure = assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            assertThat(failure).hasMessageThat().contains("cache minimum time to live of 15 seconds");

            assertThrows(AccessTokenRetryAfterException.class, () -> provider.getAccessToken(false));
            verify(urlConnection, times(1)).getResponseCode();
        }
    }

    @Test
    public void shouldAcceptAccessTokenWhichOutlivesCacheMinimumTimeToLive() throws Exception {
        try (UrlAccessTokenProvider provider = providerForExpiresIn(16)) {
            provider.setCacheMinimumTimeToLive(TimeUnit.SECONDS.toMillis(15));

            assertThat(provider.getAccessToken(false).getExpires()).isEqualTo(1_000_000L + 16_000L);
        }
    }

    @Test
    public void shouldAcceptShortLivedAccessTokenWithoutCache() throws Exception {
        try (UrlAccessTokenProvider provider = providerForExpiresIn(1)) {
            assertThat(provider.getAccessToken(false).getExpires()).isEqualTo(1_000_000L + 1_000L);
        }
    }

    @ParameterizedTest
    @ValueSource(longs = {2_592_001L, 922_337_203_685_477_580L})
    public void shouldShortenLongAccessTokenLifetime(long expiresIn) throws Exception {
        // the latter would overflow when converted to milliseconds
        try (UrlAccessTokenProvider provider = providerForExpiresIn(expiresIn)) {
            assertThat(provider.getAccessToken(false).getExpires()).isEqualTo(1_000_000L + TimeUnit.SECONDS.toMillis(AbstractUrlAccessTokenProvider.MAX_EXPIRES_IN_SECONDS));
        }
    }

    @Test
    public void shouldConfigureURLConnection() throws Exception {
        when(urlConnection.getInputStream()).thenReturn(getClass().getResourceAsStream("/auth0ClientCredentialsResponse.json"));

        int connectTimeout = 10000;
        int readTimeout = 15000;

        try (DefaultAccessTokenHealthProvider urlJwkProvider = new DefaultAccessTokenHealthProvider(new UrlAccessTokenProvider(new URL("mock://localhost"), Collections.emptyMap(), Collections.emptyMap(), connectTimeout, readTimeout))) {
            AccessToken token = urlJwkProvider.getAccessToken(false);
            assertNotNull(token);

            // Request Timeout assertions
            ArgumentCaptor<Integer> connectTimeoutCaptor = ArgumentCaptor.forClass(Integer.class);
            verify(urlConnection).setConnectTimeout(connectTimeoutCaptor.capture());
            assertThat(connectTimeoutCaptor.getValue()).isEqualTo(connectTimeout);

            ArgumentCaptor<Integer> readTimeoutCaptor = ArgumentCaptor.forClass(Integer.class);
            verify(urlConnection).setReadTimeout(readTimeoutCaptor.capture());
            assertThat(readTimeoutCaptor.getValue()).isEqualTo(readTimeout);

            // Request Headers assertions
            verify(urlConnection).setRequestProperty("Accept", "application/json");
        }
    }
}
