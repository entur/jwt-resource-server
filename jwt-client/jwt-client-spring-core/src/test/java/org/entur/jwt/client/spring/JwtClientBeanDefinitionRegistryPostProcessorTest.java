package org.entur.jwt.client.spring;

import org.entur.jwt.client.AccessTokenProvider;
import org.entur.jwt.client.spring.JwtClientAutoConfiguration.JwtClientBeanDefinitionRegistryPostProcessor;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.beans.factory.support.GenericBeanDefinition;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

import java.util.Map;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class JwtClientBeanDefinitionRegistryPostProcessorTest {

    private final DefaultListableBeanFactory registry = new DefaultListableBeanFactory();

    private static JwtClientBeanDefinitionRegistryPostProcessor postProcessor(Map<String, Object> properties) {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("test", properties));

        JwtClientBeanDefinitionRegistryPostProcessor postProcessor = new JwtClientBeanDefinitionRegistryPostProcessor();
        postProcessor.setEnvironment(environment);
        return postProcessor;
    }

    private String factoryMethod(String beanName) {
        return registry.getBeanDefinition(beanName).getFactoryMethodName();
    }

    @Test
    public void shouldRegisterClientsByName() {
        postProcessor(Map.of(
                "entur.jwt.clients.auth0.a.client-id", "a",
                "entur.jwt.clients.keycloak.b.client-id", "b",
                "entur.jwt.clients.generic.c.client-id", "c"
        )).postProcessBeanDefinitionRegistry(registry);

        assertThat(registry.getBeanDefinitionNames()).asList().containsExactly("a", "b", "c");
        assertThat(factoryMethod("a")).isEqualTo("newAuth0Instance");
        assertThat(factoryMethod("b")).isEqualTo("newKeycloakInstance");
        assertThat(factoryMethod("c")).isEqualTo("newGenericInstance");
    }

    @Test
    public void shouldFailOnClientNameUsedForMoreThanOneClientType() {
        JwtClientBeanDefinitionRegistryPostProcessor postProcessor = postProcessor(Map.of(
                "entur.jwt.clients.auth0.partner.client-id", "a",
                "entur.jwt.clients.keycloak.partner.client-id", "b",
                "entur.jwt.clients.generic.other.client-id", "c"
        ));

        IllegalStateException e = assertThrows(IllegalStateException.class, () -> postProcessor.postProcessBeanDefinitionRegistry(registry));
        assertThat(e).hasMessageThat().contains("'partner' (entur.jwt.clients.auth0.partner, entur.jwt.clients.keycloak.partner)");
        assertThat(e).hasMessageThat().doesNotContain("other");

        // fails before registering any client
        assertThat(registry.getBeanDefinitionNames()).isEmpty();
    }

    @Test
    public void shouldAllowNameOfDisabledClientForAnotherClientType() {
        postProcessor(Map.of(
                "entur.jwt.clients.auth0.partner.client-id", "a",
                "entur.jwt.clients.keycloak.partner.client-id", "b",
                "entur.jwt.clients.keycloak.partner.enabled", "false"
        )).postProcessBeanDefinitionRegistry(registry);

        assertThat(registry.getBeanDefinitionNames()).asList().containsExactly("partner");
        assertThat(factoryMethod("partner")).isEqualTo("newAuth0Instance");
    }

    @Test
    public void shouldNotReplaceBeanDefinedByTheApplication() {
        GenericBeanDefinition applicationBean = new GenericBeanDefinition();
        applicationBean.setBeanClass(AccessTokenProvider.class);
        registry.registerBeanDefinition("partner", applicationBean);

        postProcessor(Map.of(
                "entur.jwt.clients.auth0.partner.client-id", "a"
        )).postProcessBeanDefinitionRegistry(registry);

        assertThat(registry.getBeanDefinition("partner")).isSameInstanceAs(applicationBean);
    }
}
