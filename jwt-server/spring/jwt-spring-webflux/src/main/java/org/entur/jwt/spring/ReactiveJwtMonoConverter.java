package org.entur.jwt.spring;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.CachingJWKSetSource;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSetBasedJWKSource;
import com.nimbusds.jose.jwk.source.JWKSetSource;
import com.nimbusds.jose.jwk.source.JWKSetSourceWrapper;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.jwk.source.URLBasedJWKSetSource;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.jwt.proc.JWTClaimsSetVerifier;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtException;
import reactor.core.Exceptions;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.security.Key;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

/**
 * Reactive JWT processing for a single tenant.
 * <br><br>
 * Looking up the keys might block (i.e. while the JWK source fetches the keys), so lookups run on the scheduler,
 * at most one at a time. Requests waiting for a lookup do not hold a thread, and continue on a non-blocking thread.
 * The keys of a lookup are then used for verifying tokens on the calling thread, so that most requests need
 * no lookup at all.
 * <br><br>
 * The keys of a lookup are used for at most 10 seconds, and never for longer than the time-to-live of the JWK source cache
 * (so a removed key might be accepted for up to 10 seconds longer than the JWK source cache alone would). If the JWK source does not cache
 * (i.e. it fetches the keys on every call), or is not known to cache (i.e. it is not built by the JWK source builder of Nimbus), the keys are
 * not reused, so that only concurrent requests share a lookup (for all keys, if the JWK source does not cache, as the result is then conclusive
 * for every request which waits for it), and a refresh for an unknown key adds the refreshed keys to the keys at hand instead of reading all keys
 * once more. The keys at hand are shared with requests while the refresh is in progress, for at most 10 seconds. Other requests wait for the
 * refresh, and then look up the keys again, as the keys at hand might include keys which the refresh removed.
 * <br><br>
 * The JWK source is read with a selector for all keys, and the keys for a token are then selected from the result. A JWK source which
 * restricts the keys by the criteria of the selector is therefore not supported.
 * <br><br>
 * At most 256 distinct lookups may wait behind the current lookup; excess lookups fail with {@linkplain JwtException}.
 * Lookups for the same algorithm and key ID are shared, and queued work is discarded when its last waiter cancels.
 * Each lookup runs in a separate scheduler task so that other tenants can make progress.
 */

public class ReactiveJwtMonoConverter implements Converter<JWT, Mono<JWTClaimsSet>> {

    // use the keys of a lookup for this long (at most), and look them up again in the background after half of it.
    // Unknown keys are looked up right away, so this only delays the removal of keys
    private static final long MAX_KEYS_TIME_TO_LIVE = TimeUnit.SECONDS.toNanos(10);
    private static final long UNKNOWN_CACHE = -1;
    private static final int MAX_PENDING_LOOKUPS = 256;

    private static final JWKSelector ALL_KEYS = new JWKSelector(new JWKMatcher.Builder().build());

    // not the processor given to the constructor, as the JWS key selector is replaced
    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
    private final JWSVerificationKeySelector<SecurityContext> selector;
    private final Scheduler scheduler;
    // zero if the keys of a lookup are not reused
    private final long keysTimeToLive;
    // false if a refresh is pointless, i.e. the JWK source does not cache
    private final boolean refreshUnknownKeys;

    private final Object lock = new Object();
    // the lookup in progress, if any
    private Lookup lookup;
    private final LinkedHashMap<LookupKey, Lookup> pendingLookups = new LinkedHashMap<>();
    // the keys of the latest successful lookup
    private volatile Keys keys;

    public ReactiveJwtMonoConverter(DefaultJWTProcessor<SecurityContext> jwtProcessor, JWSVerificationKeySelector selector) {
        this(jwtProcessor, selector, Schedulers.boundedElastic());
    }

    /**
     * Construct new instance. The given JWT processor is not modified; its JWS type verifier, JWS verifier factory and claims verifier
     * are copied to an internal processor, which selects the keys from the keys looked up from the JWK source of the given selector.
     * The verifiers are called without security context.
     * <br><br>
     * As the keys are looked up in advance, custom key selection and processing is not supported: the JWT processor must be a
     * {@linkplain DefaultJWTProcessor} (not a subclass) without a JWS key selector (or the given selector as its JWS key selector), and the
     * selector must be a {@linkplain JWSVerificationKeySelector} (not a subclass).
     *
     * @param jwtProcessor JWT processor, for the configuration of the verification
     * @param selector key selector, for the JWK source and the allowed algorithms
     * @param scheduler scheduler for looking up the keys
     * @throws IllegalArgumentException if the key selection of the JWT processor or the selector is customized, or the JWT processor is a subclass
     */

    public ReactiveJwtMonoConverter(DefaultJWTProcessor<SecurityContext> jwtProcessor, JWSVerificationKeySelector selector, Scheduler scheduler) {
        // fail closed, as custom key selection or processing (i.e. an allowlist or revocation check) would otherwise be bypassed
        JWSKeySelector<SecurityContext> jwsKeySelector = jwtProcessor.getJWSKeySelector();
        if (jwtProcessor.getClass() != DefaultJWTProcessor.class || selector.getClass() != JWSVerificationKeySelector.class
                || (jwsKeySelector != null && jwsKeySelector != selector) || jwtProcessor.getJWTClaimsSetAwareJWSKeySelector() != null) {
            throw new IllegalArgumentException("Custom key selection and processing is not supported, as keys are selected from keys looked up in advance");
        }

        this.selector = selector;
        this.scheduler = scheduler;
        long cacheTimeToLive = cacheTimeToLive(selector.getJWKSource());
        // a JWK source which is not known to cache might still do so, so look up unknown keys (but do not reuse the keys of a lookup)
        this.keysTimeToLive = Math.max(0, Math.min(MAX_KEYS_TIME_TO_LIVE, cacheTimeToLive));
        this.refreshUnknownKeys = cacheTimeToLive != 0;

        // the verifiers do not receive the security context of this converter (the looked up keys)
        JOSEObjectTypeVerifier<SecurityContext> typeVerifier = jwtProcessor.getJWSTypeVerifier();
        this.processor.setJWSTypeVerifier(typeVerifier != null ? (type, context) -> typeVerifier.verify(type, null) : null);
        this.processor.setJWSVerifierFactory(jwtProcessor.getJWSVerifierFactory());
        JWTClaimsSetVerifier<SecurityContext> claimsVerifier = jwtProcessor.getJWTClaimsSetVerifier();
        this.processor.setJWTClaimsSetVerifier(claimsVerifier != null ? (claims, context) -> claimsVerifier.verify(claims, null) : null);
        // select from the keys of a lookup (passed as the security context), so that processing never blocks
        processor.setJWSKeySelector((header, context) -> {
            if (!this.selector.isAllowed(header.getAlgorithm())) {
                return List.of();
            }
            return ((Keys) context).select(header);
        });
    }

    @Override
    public Mono<JWTClaimsSet> convert(JWT source) {
        // an encrypted or otherwise unsigned JWT is an invalid token, not a failed cast
        if (!(source.getHeader() instanceof JWSHeader jwsHeader)) {
            throw new BadJwtException("Unsupported algorithm of " + source.getHeader().getAlgorithm());
        }
        if (!selector.isAllowed(jwsHeader.getAlgorithm())) {
            throw new BadJwtException("Unsupported algorithm of " + jwsHeader.getAlgorithm());
        }

        return Mono.defer(() -> {
            Keys current = this.keys;
            long time = nanoTime();
            if (current != null && current.contains(jwsHeader) && (current.isValid(time) || current.isShared(time))) {
                if (current.isRefreshable(time)) {
                    // in the background
                    refreshKeys();
                }
                return Mono.fromCallable(() -> createClaimsSet(source, current));
            }
            return keysFor(jwsHeader)
                    // continue (i.e. the security filter chain and the request handling) on a non-blocking thread,
                    // so that the scheduler is only used for lookups
                    .publishOn(Schedulers.parallel())
                    .map(k -> createClaimsSet(source, k));
        });
    }

    // A shared lookup might not refresh this token's key. Queue one dedicated lookup in that case,
    // rather than repeatedly waking the request for every other unknown key.
    private Mono<Keys> keysFor(JWSHeader header) {
        return lookup(header).flatMap(k -> keysFor(header, k));
    }

    private Mono<Keys> keysFor(JWSHeader header, Keys keys) {
        // a JWK source which does not cache is read on every call, so the result is conclusive for all requests which waited for it
        // keys which were merged include keys at hand which the refresh might have removed, so only the token which was looked up accepts them
        if ((keys.contains(header) && !keys.merged) || keys.isLookupFor(header) || !refreshUnknownKeys) {
            return Mono.just(keys);
        }
        // wait for the refresh of the lookup (which might already have finished) rather than start a new lookup
        return keys.refresh != null ? Mono.defer(() -> awaitLookup(keys.refresh)).flatMap(k -> keysFor(header, k))
                : lookup(header, false).flatMap(k -> keysFor(header, k));
    }

    private boolean isRefreshing(Keys keys) {
        if (keys.refresh == null) {
            return false;
        }
        synchronized (lock) {
            return lookup == keys.refresh && !keys.refresh.complete;
        }
    }

    private Mono<Keys> lookup(JWSHeader header) {
        return lookup(header, true);
    }

    private Mono<Keys> lookup(JWSHeader header, boolean shared) {
        return Mono.defer(() -> {
            Lookup request;
            Mono<Keys> result;
            boolean schedule = false;
            synchronized (lock) {
                LookupKey key = new LookupKey(header);
                boolean canJoinCurrent = lookup != null && !lookup.complete && (lookup.header == null || lookup.waiters > 0);
                request = canJoinCurrent && lookup.key.equals(key) ? lookup : pendingLookups.get(key);
                if (request == null && shared) {
                    if (canJoinCurrent) {
                        request = lookup;
                    } else if (!pendingLookups.isEmpty()) {
                        request = pendingLookups.firstEntry().getValue();
                    }
                }
                if (request == null) {
                    if (lookup != null && pendingLookups.size() >= MAX_PENDING_LOOKUPS) {
                        return Mono.error(new JwtException("Too many pending key lookups"));
                    }
                    request = new Lookup(header, key);
                    if (lookup == null) {
                        lookup = request;
                        schedule = true;
                    } else {
                        pendingLookups.put(key, request);
                    }
                }
                // Register before scheduling, as a scheduler may execute the task synchronously.
                result = awaitLookup(request);
            }
            if (schedule) {
                scheduleLookup(request);
            }
            return result;
        });
    }

    private Mono<Keys> awaitLookup(Lookup request) {
        synchronized (lock) {
            request.waiters++;
            return request.sink.asMono().doFinally(signal -> {
                synchronized (lock) {
                    if (--request.waiters == 0) {
                        pendingLookups.remove(request.key, request);
                    }
                }
            });
        }
    }

    private void refreshKeys() {
        Lookup request;
        synchronized (lock) {
            if (lookup != null) {
                return;
            }
            request = new Lookup(null, new LookupKey(null));
            lookup = request;
        }
        scheduleLookup(request);
    }

    private void scheduleLookup(Lookup request) {
        try {
            scheduler.schedule(() -> runLookup(request));
        } catch (RejectedExecutionException e) {
            failLookups(request, new JwtException("Unable to look up keys", e));
        }
    }

    private void runLookup(Lookup request) {
        boolean needed;
        synchronized (lock) {
            needed = request.header == null || request.waiters > 0;
            if (!needed) {
                request.complete = true;
            }
        }
        if (needed) {
            try {
                lookup(request);
            } catch (Error e) {
                failLookups(request, new JwtException("Failed to validate the token", e));
                throw e;
            }
        }
        Lookup next;
        synchronized (lock) {
            Map.Entry<LookupKey, Lookup> entry = pendingLookups.pollFirstEntry();
            lookup = next = entry != null ? entry.getValue() : null;
        }
        if (next != null) {
            scheduleLookup(next);
        }
    }

    private void failLookups(Lookup current, JwtException failure) {
        List<Lookup> pending;
        synchronized (lock) {
            pending = new ArrayList<>(pendingLookups.values());
            pendingLookups.clear();
            current.complete = true;
            lookup = null;
        }
        current.sink.tryEmitError(failure);
        for (Lookup request : pending) {
            request.sink.tryEmitError(failure);
        }
    }

    private void lookup(Lookup request) {
        JWSHeader header = request.header;
        Sinks.One<Keys> sink = request.sink;
        // the sink of the current phase of the lookup, as the lookup is completed for waiting requests in two phases if a refresh is needed
        Sinks.One<Keys> current = sink;
        boolean merged = false;
        try {
            JWKSource<SecurityContext> jwkSource = selector.getJWKSource();

            long time = nanoTime();
            List<JWK> all = jwkSource.get(ALL_KEYS, null);

            JWKMatcher matcher = header != null && refreshUnknownKeys ? JWKMatcher.forJWSHeader(header) : null;
            if (matcher != null && all.stream().noneMatch(matcher::matches)) {
                // the keys at hand are enough for requests which do not need the unknown key (also those already waiting), so release
                // them right away. Requests for the unknown key look up again, which waits for the refresh in progress
                current = Sinks.one();
                Keys known = new Keys(new JWKSet(all), time, null, request, false);
                this.keys = known;
                synchronized (lock) {
                    request.sink = current;
                }
                sink.tryEmitValue(known);
                try {
                    // unknown key, so that the JWK source refreshes its keys
                    List<JWK> refreshed = jwkSource.get(new JWKSelector(matcher), null);
                    // keys which are reused replace the keys at hand, as a key might have been removed. Keys which are not reused are
                    // only for the requests of this lookup, so add the refreshed keys instead of reading all keys once more
                    if (keysTimeToLive > 0) {
                        all = jwkSource.get(ALL_KEYS, null);
                    } else {
                        all = merge(all, refreshed);
                        merged = true;
                    }
                } catch (RateLimitReachedException e) {
                    // use the keys at hand; any other failure is not hidden as an invalid token
                }
            }
            Keys result = new Keys(new JWKSet(all), time, header, null, merged);
            this.keys = result;
            complete(request);
            current.tryEmitValue(result);
        } catch (Throwable e) {
            // always complete the lookup, so that later requests do not wait for a lookup which never finishes
            complete(request);
            current.tryEmitError(e instanceof RuntimeException r ? r : new JwtException("Failed to validate the token", e));
            Exceptions.throwIfJvmFatal(e);
        }
    }

    private void complete(Lookup request) {
        synchronized (lock) {
            request.complete = true;
        }
    }

    // the time to live of the JWK source cache in nanoseconds, zero if the JWK source does not cache (i.e. it fetches the keys
    // on every call), or UNKNOWN_CACHE if it is not known
    private static long cacheTimeToLive(JWKSource<SecurityContext> jwkSource) {
        if (jwkSource instanceof JWKSetBasedJWKSource<SecurityContext> jwkSetBasedJwkSource) {
            JWKSetSource<SecurityContext> source = jwkSetBasedJwkSource.getJWKSetSource();
            while (source instanceof JWKSetSourceWrapper<SecurityContext> wrapper) {
                if (wrapper instanceof CachingJWKSetSource<SecurityContext> caching) {
                    return TimeUnit.MILLISECONDS.toNanos(caching.getTimeToLive());
                }
                source = wrapper.getSource();
            }
            if (source instanceof URLBasedJWKSetSource) {
                return 0;
            }
        }
        return UNKNOWN_CACHE;
    }

    private JWTClaimsSet createClaimsSet(JWT parsedToken, Keys keys) {
        try {
            return processor.process(parsedToken, keys);
        } catch (BadJOSEException ex) {
            throw new BadJwtException("Failed to validate the token", ex);
        } catch (JOSEException ex) {
            throw new JwtException("Failed to validate the token", ex);
        }
    }

    protected long nanoTime() {
        return System.nanoTime();
    }

    private static List<JWK> merge(List<JWK> keys, List<JWK> refreshed) {
        List<JWK> merged = new ArrayList<>(keys);
        for (JWK key : refreshed) {
            if (!merged.contains(key)) {
                merged.add(key);
            }
        }
        return merged;
    }

    private static boolean contains(List<JWK> keys, JWSHeader header) {
        JWKMatcher matcher = JWKMatcher.forJWSHeader(header);
        return matcher != null && keys.stream().anyMatch(matcher::matches);
    }

    private record LookupKey(JWSAlgorithm algorithm, String keyId) {

        private LookupKey(JWSHeader header) {
            this(header != null ? header.getAlgorithm() : null, header != null ? header.getKeyID() : null);
        }
    }

    private final class Lookup {

        private final JWSHeader header;
        private final LookupKey key;
        private Sinks.One<Keys> sink = Sinks.one();
        private int waiters;
        private boolean complete;

        private Lookup(JWSHeader header, LookupKey key) {
            this.header = header;
            this.key = key;
        }
    }

    // the keys of a lookup, passed as security context to the JWT processor
    private final class Keys implements SecurityContext {

        private final ImmutableJWKSet<SecurityContext> jwkSet;
        private final long time;
        // the token which the keys were looked up for, if any
        private final JWSHeader header;
        // the keys after the refresh, if the keys are those at hand while the JWK source refreshes for an unknown key
        private final Lookup refresh;
        // if the keys at hand were merged with those of the refresh, as the keys are not reused (so that removed keys are not known)
        private final boolean merged;

        private Keys(JWKSet jwkSet, long time, JWSHeader header, Lookup refresh, boolean merged) {
            this.jwkSet = new ImmutableJWKSet<>(jwkSet);
            this.time = time;
            this.header = header;
            this.refresh = refresh;
            this.merged = merged;
        }

        private boolean isValid(long time) {
            return time - this.time < keysTimeToLive;
        }

        // keys which are not reused are still shared while the lookup refreshes for an unknown key, but not for longer than keys are
        // reused at most (so that a stalled refresh does not keep old keys in use; requests then wait for the refresh)
        private boolean isShared(long time) {
            return keysTimeToLive == 0 && time - this.time < MAX_KEYS_TIME_TO_LIVE && isRefreshing(this);
        }

        private boolean isRefreshable(long time) {
            return time - this.time >= keysTimeToLive / 2;
        }

        private boolean contains(JWSHeader header) {
            return ReactiveJwtMonoConverter.contains(jwkSet.getJWKSet().getKeys(), header);
        }

        private boolean isLookupFor(JWSHeader header) {
            return this.header != null && this.header.getAlgorithm().equals(header.getAlgorithm()) && Objects.equals(this.header.getKeyID(), header.getKeyID());
        }

        private List<Key> select(JWSHeader header) throws KeySourceException {
            // i.e. the same selection as for the JWK source
            return new JWSVerificationKeySelector<>(header.getAlgorithm(), jwkSet).selectJWSKeys(header, null);
        }
    }
}
