package org.entur.jwt.client;

import java.util.concurrent.TimeUnit;

/**
 * Fails for access-tokens which expire within the minimum time to live of the cache above, as the cache would not return them.
 * The failure starts the backoff of the HTTP provider, so that the next calls do not request another (unusable) access-token
 * right away; otherwise every call would request a new access-token.
 * <br>
 * <br>
 * The builder installs this directly above a built-in HTTP provider when caching is enabled. The minimum time to live belongs to
 * this provider (i.e. to the chain), not to the HTTP provider, so chains built from the same HTTP provider do not affect each other.
 */
public class MinimumTimeToLiveAccessTokenProvider extends BaseAccessTokenProvider {

    private final AbstractUrlAccessTokenProvider httpProvider;
    private final long minimumTimeToLive;

    /**
     * Construct a new instance.
     *
     * @param provider HTTP provider, which records the backoff
     * @param minimumTimeToLive minimum time to live of the cache above, in milliseconds
     */
    public MinimumTimeToLiveAccessTokenProvider(AbstractUrlAccessTokenProvider provider, long minimumTimeToLive) {
        super(provider);
        this.httpProvider = provider;
        this.minimumTimeToLive = minimumTimeToLive;
    }

    @Override
    public AccessToken getAccessToken(boolean forceRefresh) throws AccessTokenException {
        AccessToken accessToken = provider.getAccessToken(forceRefresh);

        // the time left when the access-token arrives at the cache, of the (possibly shortened) expiry
        long timeToLive = accessToken.getExpires() - currentTimeMillis();
        if (timeToLive <= minimumTimeToLive) {
            throw httpProvider.recordFailure(new AccessTokenUnavailableException("Access-token expires in " + TimeUnit.MILLISECONDS.toSeconds(timeToLive)
                    + " seconds, which is not more than the cache minimum time to live of " + TimeUnit.MILLISECONDS.toSeconds(minimumTimeToLive)
                    + " seconds; lower the minimum time to live, or increase the access-token lifetime"));
        }
        return accessToken;
    }

    /**
     * @return minimum time to live of the cache above, in milliseconds
     */
    public long getMinimumTimeToLive() {
        return minimumTimeToLive;
    }

    /**
     * Read the clock which the access-token expiry is compared with.
     *
     * @return current wall-clock time, in milliseconds since the epoch
     */
    protected long currentTimeMillis() {
        return System.currentTimeMillis();
    }
}
