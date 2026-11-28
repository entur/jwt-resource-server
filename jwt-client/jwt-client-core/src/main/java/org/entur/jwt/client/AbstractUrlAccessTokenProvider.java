package org.entur.jwt.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Abstract provider using URL. This simple abstraction exists so that the
 * underlying HTTP client can be swapped.
 *
 */

public abstract class AbstractUrlAccessTokenProvider implements AccessTokenProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(AbstractUrlAccessTokenProvider.class);

    protected static final String CONTENT_TYPE = "application/x-www-form-urlencoded";
    protected static final String KEY_GRANT_TYPE = "grant_type";

    protected final URL issueUrl;
    protected final byte[] issueBody;
    protected final Map<String, Object> issueHeaders;

    /** Default delay after a failure without a usable Retry-After header, in milliseconds. */
    public static final long DEFAULT_RETRY_AFTER_FALLBACK_MILLIS = 15_000;

    /** Longest delay taken from the response of a failed request, in milliseconds. Longer delays are shortened, so that one bad response cannot disable the provider until restart. */
    public static final long MAX_RETRY_AFTER_MILLIS = 3_600_000;

    /** Longest access-token lifetime taken from a response, in seconds (30 days, the longest Auth0 allows). Longer lifetimes are shortened, so that the access-token is still refreshed (and the expiry does not overflow). */
    public static final long MAX_EXPIRES_IN_SECONDS = TimeUnit.DAYS.toSeconds(30);

    private static final String RETRY_AFTER_HEADER = "Retry-After";
    // Auth0 and Okta respectively; both are UNIX timestamps in seconds
    private static final String RATE_LIMIT_RESET_HEADER = "X-RateLimit-Reset";
    private static final String RATE_LIMIT_RESET_HEADER_HYPHENATED = "X-Rate-Limit-Reset";
    private static final List<String> CONTEXT_HEADERS = List.of(RETRY_AFTER_HEADER,
            "X-RateLimit-Limit", "X-RateLimit-Remaining", RATE_LIMIT_RESET_HEADER,
            "X-Rate-Limit-Limit", "X-Rate-Limit-Remaining", RATE_LIMIT_RESET_HEADER_HYPHENATED,
            "Auth0-Client-Quota-Limit", "Auth0-Organization-Quota-Limit");

    private volatile long retryAfterFallbackMillis = DEFAULT_RETRY_AFTER_FALLBACK_MILLIS;
    private final AtomicReference<Long> retryAfterDeadlineNanos = new AtomicReference<>();
    // the minimum time to live of the cache above this provider (in milliseconds), or negative if there is no cache
    private volatile long cacheMinimumTimeToLive = -1;

    public AbstractUrlAccessTokenProvider(URL issueUrl, Map<String, Object> parameters, Map<String, Object> headers) {
        super();

        checkArgument(issueUrl != null, "A non-null url is required");
        checkArgument(parameters != null, "A non-null body parameters is required");
        checkArgument(headers != null, "A non-null headers is required");

        this.issueUrl = issueUrl;
        this.issueBody = createBody(parameters);
        this.issueHeaders = headers;
    }

    protected void checkArgument(boolean valid, String message) {
        if (!valid) {
            throw new IllegalArgumentException(message);
        }
    }

    protected byte[] createBody(Map<String, Object> map) {
        StringBuilder builder = new StringBuilder();

        if (!map.isEmpty()) {
            for (Entry<String, Object> entry : map.entrySet()) {
                builder.append(entry.getKey());
                builder.append('=');
                builder.append(encode(entry.getValue().toString()));
                builder.append('&');
            }
            builder.setLength(builder.length() - 1);
        }
        return builder.toString().getBytes(StandardCharsets.UTF_8);
    }

    protected String encode(String value) {
        try {
            return URLEncoder.encode(value, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException e) {
            throw new IllegalArgumentException(e);
        }
    }

    protected abstract ClientCredentialsResponse getToken() throws AccessTokenException;

    /**
     * Refuse to send a token request while the retry deadline is active.
     *
     * @param cause failure which led to this request, or null
     * @throws AccessTokenRetryAfterException if the deadline has not yet elapsed
     */
    protected void checkRetryDeadline(Throwable cause) throws AccessTokenRetryAfterException {
        Long deadline = getRetryAfterDeadlineNanos();
        if (deadline != null && deadline - nanoTime() > 0) {
            throw new AccessTokenRetryAfterException("Token request deferred until the retry deadline", cause, deadline);
        }
    }

    /**
     * Start the fallback backoff for a failed token request, unless the failure already carries a deadline.
     *
     * @param failure the failed request
     * @return the exception to throw; unavailable failures carry the deadline, others keep their type
     */
    protected AccessTokenException recordFailure(AccessTokenException failure) {
        long fallbackMillis = retryAfterFallbackMillis;
        if (failure instanceof AccessTokenRetryAfterException || fallbackMillis == 0) {
            return failure;
        }
        long deadline = deferTokenRequests(TimeUnit.MILLISECONDS.toNanos(fallbackMillis));
        if (failure instanceof AccessTokenUnavailableException) {
            return new AccessTokenRetryAfterException(failure.getMessage(), failure, deadline);
        }
        return failure;
    }

    /**
     * Record a failed HTTP response's retry deadline, or the configured fallback.
     *
     * @param message failure description
     * @param headers response header lookup by name, or null when no headers are available
     * @return unavailable exception carrying the fixed deadline, or an ordinary one when no deadline can be derived and the fallback is zero
     * @see #retryAfterException(String, Function, Throwable)
     */
    protected AccessTokenUnavailableException retryAfterException(String message, Function<String, String> headers) {
        return retryAfterException(message, headers, null);
    }

    /**
     * Record a failed HTTP response's retry deadline and retain its cause.
     * <p>
     * The delay is taken from Retry-After, otherwise from the X-RateLimit-Reset or X-Rate-Limit-Reset
     * UNIX timestamp, otherwise from the configured fallback. A reset timestamp which is not in the future is ignored.
     * The rate limit headers which are present are kept as context on the exception, and appended to its message.
     *
     * @param message failure description
     * @param headers response header lookup by name, or null when no headers are available
     * @param cause original HTTP failure, or null
     * @return unavailable exception with a deadline, or an ordinary one when no deadline can be derived and the fallback is zero
     */
    protected AccessTokenUnavailableException retryAfterException(String message, Function<String, String> headers, Throwable cause) {
        Map<String, String> context = rateLimitHeaders(headers);
        if (!context.isEmpty()) {
            message = message + " " + context.entrySet().stream().map(e -> e.getKey() + ":" + e.getValue()).collect(Collectors.joining(", "));
        }
        Long delay = parseRetryAfterNanos(context.get(RETRY_AFTER_HEADER));
        if (delay == null) {
            delay = parseResetNanos(context.get(RATE_LIMIT_RESET_HEADER));
        }
        if (delay == null) {
            delay = parseResetNanos(context.get(RATE_LIMIT_RESET_HEADER_HYPHENATED));
        }
        if (delay != null && delay > TimeUnit.MILLISECONDS.toNanos(MAX_RETRY_AFTER_MILLIS)) {
            LOGGER.warn("The response asks for a longer delay than {} seconds; using that instead", TimeUnit.MILLISECONDS.toSeconds(MAX_RETRY_AFTER_MILLIS));
            delay = TimeUnit.MILLISECONDS.toNanos(MAX_RETRY_AFTER_MILLIS);
        }
        if (delay == null) {
            long fallbackMillis = retryAfterFallbackMillis;
            if (fallbackMillis == 0) {
                return new AccessTokenUnavailableException(message, cause);
            }
            delay = TimeUnit.MILLISECONDS.toNanos(fallbackMillis);
        }
        return new AccessTokenRetryAfterException(message, cause, deferTokenRequests(delay), context);
    }

    private static Map<String, String> rateLimitHeaders(Function<String, String> headers) {
        Map<String, String> context = new LinkedHashMap<>();
        if (headers != null) {
            for (String name : CONTEXT_HEADERS) {
                String value = headers.apply(name);
                if (value != null) {
                    context.put(name, value);
                }
            }
        }
        return context;
    }

    private Long parseResetNanos(String header) {
        if (header == null || header.isBlank()) {
            return null;
        }
        try {
            long millis = Math.subtractExact(Math.multiplyExact(Long.parseLong(header.trim()), 1000L), currentTimeMillis());
            return millis > 0 ? TimeUnit.MILLISECONDS.toNanos(millis) : null;
        } catch (NumberFormatException | ArithmeticException e) {
            LOGGER.warn("Invalid rate limit reset header ignored");
            return null;
        }
    }

    private Long parseRetryAfterNanos(String header) {
        if (header == null || header.isBlank()) {
            return null;
        }
        String value = header.trim();
        try {
            if (value.matches("[0-9]+")) {
                try {
                    return TimeUnit.SECONDS.toNanos(Long.parseLong(value));
                } catch (NumberFormatException e) {
                    // beyond the range of a long; shortened to the maximum delay by the caller
                    return Long.MAX_VALUE;
                }
            }
            long millis = Math.subtractExact(ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME)
                    .toInstant().toEpochMilli(), currentTimeMillis());
            return TimeUnit.MILLISECONDS.toNanos(Math.max(0L, millis));
        } catch (DateTimeException | ArithmeticException e) {
            LOGGER.warn("Invalid Retry-After header ignored");
            return null;
        }
    }

    // atomic maximum: the response handling of an abandoned request can overlap with the caller recording its failure
    private long deferTokenRequests(long delayNanos) {
        long now = nanoTime();
        return retryAfterDeadlineNanos.updateAndGet(current -> current == null || delayNanos > current - now ? now + delayNanos : current);
    }

    /**
     * Read the current token-request backoff without starting a request.
     *
     * @return JVM-local deadline in the {@link System#nanoTime()} time domain, or null if none is known;
     *         the deadline may already have elapsed
     */
    public Long getRetryAfterDeadlineNanos() {
        return retryAfterDeadlineNanos.get();
    }

    /**
     * Configure the fallback used when a failed request has no usable server delay.
     *
     * @param millis fallback after failure without a usable header; zero leaves such failures ordinary, so no deadline is recorded and the retry wrapper may retry once
     */
    public void setRetryAfterFallbackMillis(long millis) {
        checkArgument(millis >= 0, "Retry-After fallback must not be negative");
        retryAfterFallbackMillis = millis;
    }

    /**
     * Read the clock used for retry deadlines.
     * @return current monotonic time, in nanoseconds
     */
    protected long nanoTime() {
        return System.nanoTime();
    }

    /**
     * Read the clock used to interpret HTTP-dates and token lifetimes.
     * @return current wall-clock time, in milliseconds since the epoch
     */
    protected long currentTimeMillis() {
        return System.currentTimeMillis();
    }

    @Override
    public AccessToken getAccessToken(boolean forceRefresh) throws AccessTokenException {
        long time = currentTimeMillis();

        checkRetryDeadline(null);

        ClientCredentialsResponse token;
        try {
            token = getToken();
        } catch (AccessTokenException e) {
            throw recordFailure(e);
        }

        return new AccessToken(token.getAccessToken(), token.getTokenType(), getExpires(time, token));
    }

    /**
     * @param time time of the request, in milliseconds since the epoch
     * @param token validated response
     * @return expiry of the access-token, in milliseconds since the epoch; at most {@link #MAX_EXPIRES_IN_SECONDS} after the request
     */
    protected long getExpires(long time, ClientCredentialsResponse token) {
        long expiresIn = token.getExpiresIn();
        if (expiresIn > MAX_EXPIRES_IN_SECONDS) {
            LOGGER.warn("Access-token expires in {} seconds; using {} seconds instead", expiresIn, MAX_EXPIRES_IN_SECONDS);
            expiresIn = MAX_EXPIRES_IN_SECONDS;
        }
        return time + TimeUnit.SECONDS.toMillis(expiresIn);
    }

    @Override
    public void close() throws IOException {
        // NOOP, access-tokens are stateless
    }

    /**
     * Set the minimum time to live of the cache above this provider. If set, a response with an access-token which expires
     * within this time is a failure (with backoff), as the cache would not return the access-token. Otherwise every call
     * would request a new access-token.
     *
     * @param minimumTimeToLive minimum time to live in milliseconds, or negative if there is no cache
     */
    public void setCacheMinimumTimeToLive(long minimumTimeToLive) {
        this.cacheMinimumTimeToLive = minimumTimeToLive;
    }

    /**
     * @return the minimum time to live of the cache above this provider in milliseconds, or negative if there is no cache
     */
    public long getCacheMinimumTimeToLive() {
        return cacheMinimumTimeToLive;
    }

    protected void validate(ClientCredentialsResponse clientCredentialsResponse) throws AccessTokenUnavailableException {
        if (clientCredentialsResponse == null) {
            throw new AccessTokenUnavailableException("Response body is empty");
        }
        if (clientCredentialsResponse.getExpiresIn() == null) {
            throw new AccessTokenUnavailableException("Expires-in is not specified");
        }
        if (clientCredentialsResponse.getTokenType() == null) {
            throw new AccessTokenUnavailableException("Token-type is not specified");
        }
        if (clientCredentialsResponse.getAccessToken() == null) {
            throw new AccessTokenUnavailableException("Access-token is not specified");
        }
        long expiresIn = clientCredentialsResponse.getExpiresIn();
        if (expiresIn <= 0) {
            throw new AccessTokenUnavailableException("Expires-in must be positive, was " + expiresIn);
        }
        long minimumTimeToLive = this.cacheMinimumTimeToLive;
        // (toMillis saturates instead of overflowing)
        if (minimumTimeToLive >= 0 && TimeUnit.SECONDS.toMillis(expiresIn) <= minimumTimeToLive) {
            throw new AccessTokenUnavailableException("Access-token expires in " + expiresIn + " seconds, which is not more than the cache minimum time to live of "
                    + TimeUnit.MILLISECONDS.toSeconds(minimumTimeToLive) + " seconds; lower the minimum time to live, or increase the access-token lifetime");
        }
    }
}
