package org.entur.jwt.spring;

import org.entur.jwt.spring.decode.ClosableJwtDecoders;
import org.entur.jwt.spring.config.EnturAuthorizeHttpRequestsCustomizer;
import org.entur.jwt.spring.config.EnturOauth2ResourceServerCustomizer;
import org.entur.jwt.spring.config.JwtMappedDiagnosticContextFilter;
import org.entur.jwt.spring.decode.JwtHeaderToIssuerMapperDecider;
import org.entur.jwt.spring.decode.JwtHeaderToIssuerMapper;
import org.entur.jwt.spring.filter.log.JwtMappedDiagnosticContextMapper;
import org.entur.jwt.spring.filter.log.JwtMappedDiagnosticContextMapperFactory;
import org.entur.jwt.spring.properties.Auth0Flavour;
import org.entur.jwt.spring.properties.AuthorizationProperties;
import org.entur.jwt.spring.properties.Flavours;
import org.entur.jwt.spring.properties.JwtProperties;
import org.entur.jwt.spring.properties.KeycloakFlavour;
import org.entur.jwt.spring.properties.MdcProperties;
import org.entur.jwt.spring.properties.SecurityProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanFactoryUtils;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.header.writers.XXssProtectionHeaderWriter;
import org.springframework.util.ClassUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.springframework.security.config.http.SessionCreationPolicy.STATELESS;

@Configuration
@ConditionalOnExpression("${entur.authorization.enabled:true} || ${entur.jwt.enabled:true}")
@EnableConfigurationProperties({ SecurityProperties.class })
@AutoConfigureAfter(JwtWebAutoConfiguration.class)
@AutoConfigureBefore({ SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class,
        OAuth2ResourceServerWebSecurityAutoConfiguration.class })
public class JwtWebSecurityChainAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(JwtWebSecurityChainAutoConfiguration.class);

    // Eager bean initialization sees all definitions, including later
    // auto-configurations.
    @Bean
    @Lazy(false)
    @ConditionalOnProperty(name = { "entur.authorization.enabled" }, havingValue = "true", matchIfMissing = true)
    public InitializingBean authorizationConfigurationGuard(ConfigurableListableBeanFactory beanFactory) {
        return () -> rejectCustomSecurityFilterChains(beanFactory, "Authorization", "entur.authorization.enabled");
    }

    @Bean
    @Lazy(false)
    @ConditionalOnProperty(name = { "entur.jwt.enabled" }, havingValue = "true", matchIfMissing = true)
    public InitializingBean jwtConfigurationGuard(ConfigurableListableBeanFactory beanFactory) {
        return () -> rejectCustomSecurityFilterChains(beanFactory, "JWT authentication", "entur.jwt.enabled");
    }

    private static void rejectCustomSecurityFilterChains(ConfigurableListableBeanFactory beanFactory, String protection, String optOutProperty) {
        List<String> customChains = Arrays.stream(BeanFactoryUtils.beanNamesForTypeIncludingAncestors(beanFactory, SecurityFilterChain.class, true, false))
                .filter(name -> !isStarterSecurityFilterChain(beanFactory, name)).toList();
        if (!customChains.isEmpty()) {
            throw new IllegalStateException(protection + " does not work with preexisting spring filter chain " + customChains + ". Add '" + optOutProperty
                    + "=false' or disable this starter using @SpringBootApplication(exclude = {" + JwtWebSecurityChainAutoConfiguration.class.getSimpleName() + ".class}).");
        }
    }

    private static boolean isStarterSecurityFilterChain(ConfigurableListableBeanFactory beanFactory, String beanName) {
        if (!beanFactory.containsBeanDefinition(beanName)) {
            return false;
        }
        String factoryBeanName = beanFactory.getBeanDefinition(beanName).getFactoryBeanName();
        Class<?> factoryType = factoryBeanName != null ? beanFactory.getType(factoryBeanName, false) : null;
        return factoryType != null && ClassUtils.getUserClass(factoryType) == CompositeWebSecurityConfigurerAdapter.class;
    }

    @Bean
    @ConditionalOnProperty(name = { "entur.jwt.enabled" }, havingValue = "true", matchIfMissing = true)
    @ConditionalOnMissingBean(JwtAuthorityEnricher.class)
    public JwtAuthorityEnricher jwtAuthorityEnricher() {
        return new DefaultJwtAuthorityEnricher();
    }

    @Bean
    @ConditionalOnProperty(name = { "entur.jwt.enabled" }, havingValue = "true", matchIfMissing = true)
    @ConditionalOnMissingBean(UserDetailsService.class)
    public UserDetailsService userDetailsService() {
        return new NoUserDetailsService(); // avoid the default user.
    }

    @Configuration
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    @ConditionalOnExpression("${entur.authorization.enabled:true} || ${entur.jwt.enabled:true}")
    @EnableMethodSecurity(prePostEnabled = true, securedEnabled = true)
    public static class CompositeWebSecurityConfigurerAdapter {

        private SecurityProperties securityProperties;

        public CompositeWebSecurityConfigurerAdapter(SecurityProperties securityProperties) {
            this.securityProperties = securityProperties;
        }

        @Bean
        @ConditionalOnExpression("${entur.authorization.enabled:true} && !${entur.jwt.enabled:true}")
        public SecurityFilterChain securityWebFilterChain(HttpSecurity http) throws Exception {
            log.info("Configure without JWT");

            AuthorizationProperties authorization = securityProperties.getAuthorization();
            if (authorization.isEnabled()) {
                http.authorizeHttpRequests(new EnturAuthorizeHttpRequestsCustomizer(authorization));
            }

            return getSecurityFilterChain(http);
        }

        @Bean
        @ConditionalOnExpression("${entur.jwt.enabled:true}")
        public SecurityFilterChain filterChain(HttpSecurity http, ClosableJwtDecoders jwtDecoders, List<JwtAuthorityEnricher> jwtAuthorityEnrichers,
                @Autowired(required = false) JwtHeaderToIssuerMapper jwtHeaderToIssuerMapper, @Autowired(required = false) JwtHeaderToIssuerMapperDecider jwtHeaderToIssuerMapperDecider)
                throws Exception {

            AuthorizationProperties authorization = securityProperties.getAuthorization();
            if (authorization.isEnabled()) {
                http.authorizeHttpRequests(new EnturAuthorizeHttpRequestsCustomizer(authorization));
            }

            JwtProperties jwt = securityProperties.getJwt();
            if (jwt.isEnabled()) {

                Flavours flavours = jwt.getFlavours();
                if (flavours.isEnabled()) {
                    List<JwtAuthorityEnricher> enrichers = new ArrayList<>(jwtAuthorityEnrichers);

                    Auth0Flavour auth0 = flavours.getAuth0();
                    if (auth0.isEnabled()) {
                        enrichers.add(new Auth0JwtAuthorityEnricher());
                    }

                    KeycloakFlavour keycloak = flavours.getKeycloak();
                    if (keycloak.isEnabled()) {
                        enrichers.add(new KeycloakJwtAuthorityEnricher(keycloak.getClientId()));
                    }

                    jwtAuthorityEnrichers = enrichers;
                }

                boolean mapHeaderToIssuer = jwt.getDecode().getHeader().getMapToIssuer().isEnabled();
                http.oauth2ResourceServer(new EnturOauth2ResourceServerCustomizer(jwtAuthorityEnrichers, mapHeaderToIssuer, jwtHeaderToIssuerMapper, jwtHeaderToIssuerMapperDecider, jwtDecoders));
            }

            MdcProperties mdc = jwt.getMdc();
            if (mdc.isEnabled()) {
                JwtMappedDiagnosticContextMapperFactory factory = new JwtMappedDiagnosticContextMapperFactory();
                JwtMappedDiagnosticContextMapper mapper = factory.mapper(mdc);
                JwtMappedDiagnosticContextFilter filter = new JwtMappedDiagnosticContextFilter(mapper);

                http.addFilterBefore(filter, AuthorizationFilter.class);
            }

            return getSecurityFilterChain(http);
        }

        private static DefaultSecurityFilterChain getSecurityFilterChain(HttpSecurity http) throws Exception {
            // https://www.baeldung.com/spring-prevent-xss
            http.headers(c -> c.xssProtection(x -> {
                x.headerValue(XXssProtectionHeaderWriter.HeaderValue.ENABLED_MODE_BLOCK);
            }).contentSecurityPolicy(contentSecurityPolicyConfig -> contentSecurityPolicyConfig.policyDirectives("script-src 'self'")));

            return http.sessionManagement(c -> {
                c.sessionCreationPolicy(STATELESS);
            }).csrf(c -> c.disable()).formLogin(c -> c.disable()).httpBasic(c -> c.disable()).logout(c -> c.disable()).cors(Customizer.withDefaults()).build();
        }

    }

}
