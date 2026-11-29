package org.entur.jwt.spring;

import jakarta.servlet.Filter;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.LazyInitializationBeanFactoryPostProcessor;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.Order;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.BeanIds;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;

import static org.assertj.core.api.Assertions.assertThat;

public class CustomSecurityFilterChainGuardTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(JwtAutoConfiguration.class, JwtWebAutoConfiguration.class, JwtWebSecurityChainAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class))
            .withPropertyValues("entur.jwt.tenants.a.issuer=https://issuer.a", "entur.jwt.tenants.a.jwk.location=http://localhost:1/jwks.json", "entur.jwt.claims.audiences=https://my.audience");

    // Context runners need SpringApplication's lazy-init post-processor explicitly.
    private final WebApplicationContextRunner lazyRunner = runner.withPropertyValues("spring.main.lazy-initialization=true")
            .withInitializer(context -> context.addBeanFactoryPostProcessor(new LazyInitializationBeanFactoryPostProcessor()));

    @TestConfiguration(proxyBeanMethods = false)
    static class CustomSecurityFilterChainConfiguration {
        @Bean
        @Order(0)
        SecurityFilterChain extraHeaders(HttpSecurity http) throws Exception {
            return http.securityMatcher("/probe/**").headers(headers -> headers.frameOptions(frame -> frame.deny())).build();
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    @EnableWebSecurity
    @Import(CustomSecurityFilterChainConfiguration.class)
    static class ExplicitWebSecurityConfiguration {
    }

    @TestConfiguration(proxyBeanMethods = false)
    @AutoConfigureAfter(JwtWebSecurityChainAutoConfiguration.class)
    static class LaterSecurityFilterChainAutoConfiguration {
        @Bean
        @Order(0)
        SecurityFilterChain laterChain(HttpSecurity http) throws Exception {
            return http.securityMatcher("/probe/**").headers(headers -> headers.frameOptions(frame -> frame.deny())).build();
        }
    }

    @ParameterizedTest
    @ValueSource(classes = { CustomSecurityFilterChainConfiguration.class, ExplicitWebSecurityConfiguration.class })
    public void testFailsWithCustomSecurityFilterChain(Class<?> configuration) {
        runner.withUserConfiguration(configuration).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class).hasMessageContaining("preexisting spring filter chain");
        });
    }

    @ParameterizedTest
    @ValueSource(classes = { CustomSecurityFilterChainConfiguration.class, ExplicitWebSecurityConfiguration.class })
    public void testFailsWithCustomSecurityFilterChainWhenOnlyJwtDisabled(Class<?> configuration) {
        runner.withUserConfiguration(configuration).withPropertyValues("entur.jwt.enabled=false").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class).hasMessageContaining("Authorization does not work with preexisting spring filter chain")
                    .hasMessageContaining("entur.authorization.enabled=false");
        });
    }

    @ParameterizedTest
    @ValueSource(classes = { CustomSecurityFilterChainConfiguration.class, ExplicitWebSecurityConfiguration.class })
    public void testFailsWithCustomSecurityFilterChainWhenOnlyAuthorizationDisabled(Class<?> configuration) {
        runner.withUserConfiguration(configuration).withPropertyValues("entur.authorization.enabled=false").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class).hasMessageContaining("JWT authentication does not work with preexisting spring filter chain")
                    .hasMessageContaining("entur.jwt.enabled=false");
        });
    }

    @ParameterizedTest
    @ValueSource(classes = { CustomSecurityFilterChainConfiguration.class, ExplicitWebSecurityConfiguration.class })
    public void testStartsWithCustomSecurityFilterChainWhenDisabled(Class<?> configuration) {
        runner.withUserConfiguration(configuration).withPropertyValues("entur.jwt.enabled=false", "entur.authorization.enabled=false").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).getBeans(SecurityFilterChain.class).containsOnlyKeys("extraHeaders");
        });
    }

    @ParameterizedTest
    @CsvSource({ "true, true", "true, false", "false, true" })
    public void testFailsWithCustomSecurityFilterChainWithLazyInitialization(boolean jwtEnabled, boolean authorizationEnabled) {
        lazyRunner.withUserConfiguration(CustomSecurityFilterChainConfiguration.class).withPropertyValues("entur.jwt.enabled=" + jwtEnabled, "entur.authorization.enabled=" + authorizationEnabled)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class).hasMessageContaining("preexisting spring filter chain")
                            .hasMessageContaining("extraHeaders");
                });
    }

    @ParameterizedTest
    @CsvSource({ "true, true, false", "true, false, false", "false, true, false", "true, true, true", "true, false, true", "false, true, true" })
    public void testFailsWithLaterSecurityFilterChain(boolean jwtEnabled, boolean authorizationEnabled, boolean lazyInitialization) {
        (lazyInitialization ? lazyRunner : runner).withConfiguration(AutoConfigurations.of(LaterSecurityFilterChainAutoConfiguration.class))
                .withPropertyValues("entur.jwt.enabled=" + jwtEnabled, "entur.authorization.enabled=" + authorizationEnabled).run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class).hasMessageContaining("preexisting spring filter chain")
                            .hasMessageContaining("laterChain");
                });
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    public void testStartsWithLaterSecurityFilterChainWhenDisabled(boolean lazyInitialization) {
        (lazyInitialization ? lazyRunner : runner).withConfiguration(AutoConfigurations.of(LaterSecurityFilterChainAutoConfiguration.class))
                .withPropertyValues("entur.jwt.enabled=false", "entur.authorization.enabled=false").run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).getBeans(SecurityFilterChain.class).containsOnlyKeys("laterChain");
                });
    }

    @ParameterizedTest
    @ValueSource(strings = { "filterChain", "securityWebFilterChain" })
    public void testFailsWithCustomChainUsingStarterBeanName(String beanName) {
        runner.withBean(beanName, SecurityFilterChain.class, () -> new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE)).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().isInstanceOf(IllegalStateException.class).hasMessageContaining("preexisting spring filter chain").hasMessageContaining(beanName);
        });
    }

    @ParameterizedTest
    @CsvSource({ "false, ''", "false, Bearer forged.invalid.signature", "true, ''", "true, Bearer forged.invalid.signature" })
    public void testStarterChainStillRejectsUnauthenticatedRequestsWithSpringBootAutoConfigurations(boolean lazyInitialization, String authorization) {
        (lazyInitialization ? lazyRunner : runner)
                .withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class, OAuth2ResourceServerAutoConfiguration.class,
                        OAuth2ResourceServerWebSecurityAutoConfiguration.class))
                .withPropertyValues("spring.security.oauth2.resourceserver.jwt.jwk-set-uri=http://localhost:1/jwks.json", "entur.jwt.decode.fail-on-jwt-decoder-bean=false").run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).getBeans(SecurityFilterChain.class).containsOnlyKeys("filterChain");

                    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/probe/protected");
                    request.setServletPath("/probe/protected");
                    if (!authorization.isEmpty()) {
                        request.addHeader("Authorization", authorization);
                    }
                    MockHttpServletResponse response = new MockHttpServletResponse();
                    MockFilterChain chain = new MockFilterChain();
                    context.getBean(BeanIds.SPRING_SECURITY_FILTER_CHAIN, Filter.class).doFilter(request, response, chain);

                    assertThat(response.getStatus()).isEqualTo(401);
                    assertThat(chain.getRequest()).isNull();
                });
    }
}
