package org.entur.jwt.spring.config;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.entur.jwt.spring.EnrichedJwtGrantedAuthoritiesConverter;
import org.entur.jwt.spring.JwtAuthorityEnricher;
import org.entur.jwt.spring.ReactiveJwtMonoConverter;
import org.entur.jwt.spring.decode.JwtDecoderValidators;
import org.entur.jwt.spring.decode.JwtHeaderToIssuerMapperDecider;
import org.entur.jwt.spring.decode.JwtHeaderToIssuerMapper;
import org.entur.jwt.spring.decode.RequiredExpiryJwtClaimsSetVerifier;
import org.entur.jwt.spring.properties.JwtDecodeProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtIssuerReactiveAuthenticationManagerResolver;
import org.springframework.security.oauth2.server.resource.authentication.JwtReactiveAuthenticationManager;
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class ReactiveEnturOauth2ResourceServerCustomizer implements Customizer<ServerHttpSecurity.OAuth2ResourceServerSpec> {

    private static Logger LOGGER = LoggerFactory.getLogger(ReactiveEnturOauth2ResourceServerCustomizer.class);

    private final Map<String, JWKSource> jwkSources;
    private final List<JwtAuthorityEnricher> jwtAuthorityEnrichers;
    private final List<OAuth2TokenValidator<Jwt>> jwtValidators;
    private final JwtDecodeProperties properties;
    private final JwtHeaderToIssuerMapper jwtHeaderToIssuerMapper;
    private final JwtHeaderToIssuerMapperDecider jwtHeaderToIssuerMapperDecider;
    private final Scheduler jwtProcessingScheduler;

    public ReactiveEnturOauth2ResourceServerCustomizer(Map<String, JWKSource> jwkSources, List<JwtAuthorityEnricher> jwtAuthorityEnrichers, List<OAuth2TokenValidator<Jwt>> jwtValidators,
                                               JwtDecodeProperties properties,
                                               JwtHeaderToIssuerMapper jwtHeaderToIssuerMapper,
                                               JwtHeaderToIssuerMapperDecider jwtHeaderToIssuerMapperDecider
                                               ) {
        this(jwkSources, jwtAuthorityEnrichers, jwtValidators, properties, jwtHeaderToIssuerMapper, jwtHeaderToIssuerMapperDecider, Schedulers.boundedElastic());
    }

    public ReactiveEnturOauth2ResourceServerCustomizer(Map<String, JWKSource> jwkSources, List<JwtAuthorityEnricher> jwtAuthorityEnrichers, List<OAuth2TokenValidator<Jwt>> jwtValidators,
                                               JwtDecodeProperties properties,
                                               JwtHeaderToIssuerMapper jwtHeaderToIssuerMapper,
                                               JwtHeaderToIssuerMapperDecider jwtHeaderToIssuerMapperDecider,
                                               Scheduler jwtProcessingScheduler
                                               ) {
        this.jwkSources = jwkSources;
        this.jwtAuthorityEnrichers = jwtAuthorityEnrichers;
        this.jwtValidators = jwtValidators;
        this.properties = properties;
        this.jwtHeaderToIssuerMapper = jwtHeaderToIssuerMapper;
        this.jwtHeaderToIssuerMapperDecider = jwtHeaderToIssuerMapperDecider;
        this.jwtProcessingScheduler = jwtProcessingScheduler;
    }

    @Override
    public void customize(ServerHttpSecurity.OAuth2ResourceServerSpec configurer) {

        if(LOGGER.isInfoEnabled()) LOGGER.info("Customize {} issuers", jwkSources.size());

        Map<String, ReactiveAuthenticationManager> map = new HashMap<>(); // thread safe for reading

        for (Map.Entry<String, JWKSource> entry : jwkSources.entrySet()) {
            JWKSource jwkSource = entry.getValue();

            JWSVerificationKeySelector verificationKeySelector = new JWSVerificationKeySelector(JWSAlgorithm.Family.SIGNATURE, jwkSource);

            // no JWS key selector, as the converter selects the keys
            DefaultJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
            // the claims (including the expiry time) are validated by the JWT validators; only require the expiry,
            // as the validators accept JWTs without one
            jwtProcessor.setJWTClaimsSetVerifier(new RequiredExpiryJwtClaimsSetVerifier<>());

            ReactiveJwtMonoConverter reactiveConverter = new ReactiveJwtMonoConverter(jwtProcessor, verificationKeySelector, jwtProcessingScheduler);

            NimbusReactiveJwtDecoder decoder = new NimbusReactiveJwtDecoder(reactiveConverter);

            decoder.setJwtValidator(JwtDecoderValidators.create(entry.getKey(), jwtValidators));

            JwtReactiveAuthenticationManager jwtReactiveAuthenticationManager = new JwtReactiveAuthenticationManager(decoder);

            JwtAuthenticationConverter jwtAuthenticationConverter = new JwtAuthenticationConverter();
            jwtAuthenticationConverter.setJwtGrantedAuthoritiesConverter(new EnrichedJwtGrantedAuthoritiesConverter(jwtAuthorityEnrichers));

            jwtReactiveAuthenticationManager.setJwtAuthenticationConverter(new ReactiveJwtAuthenticationConverterAdapter(jwtAuthenticationConverter));

            map.put(entry.getKey(), jwtReactiveAuthenticationManager);
        }

        if(map.size() == 1) {
            ReactiveAuthenticationManager next = map.values().iterator().next();
            Mono<ReactiveAuthenticationManager> authenticationManager = Mono.just(next);
            configurer.authenticationManagerResolver(request -> authenticationManager);
        } else {
            ReactiveIssuerAuthenticationManagerResolver issuer = new ReactiveIssuerAuthenticationManagerResolver(map);

            if(properties.getHeader().getMapToIssuer().isEnabled()) {
                if(jwtHeaderToIssuerMapper == null) {
                    throw new IllegalStateException("JwtHeaderToIssuerMapper bean is required when 'entur.jwt.decode.header.map-to-issuer.enabled=true' but was not found in the application context");
                }
                if(jwtHeaderToIssuerMapperDecider == null) {
                    throw new IllegalStateException("JwtHeaderToIssuerMapperDecider bean is required when 'entur.jwt.decode.header.map-to-issuer.enabled=true' but was not found in the application context");
                }
                FastReactiveIssuerAuthenticationManager fastIssuerAuthenticationManager = new FastReactiveIssuerAuthenticationManager(issuer, jwtHeaderToIssuerMapper, jwtHeaderToIssuerMapperDecider);
                Mono<ReactiveAuthenticationManager> mono = Mono.just(fastIssuerAuthenticationManager);
                configurer.authenticationManagerResolver(request -> mono);
            } else {
                JwtIssuerReactiveAuthenticationManagerResolver jwtIssuerAuthenticationManagerResolver = new JwtIssuerReactiveAuthenticationManagerResolver(issuer);

                configurer.authenticationManagerResolver(jwtIssuerAuthenticationManagerResolver);
            }
        }
    }
}
