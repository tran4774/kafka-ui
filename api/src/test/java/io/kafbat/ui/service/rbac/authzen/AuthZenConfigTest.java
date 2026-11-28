package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.kafbat.ui.config.auth.OAuthProperties;
import io.kafbat.ui.util.DynamicConfigOperations;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;

class AuthZenConfigTest {

  private static final String ENABLED = "rbac.authzen.enabled=true";
  private static final String URL = "rbac.authzen.url=http://localhost:1";
  private static final String KEYCLOAK_PROVIDER = "auth.oauth2.client.keycloak.provider=keycloak";
  private static final String KEYCLOAK_CLIENT_ID = "auth.oauth2.client.keycloak.client-id=ui";
  private static final String GITHUB_PROVIDER = "auth.oauth2.client.github.provider=github";
  private static final String GITHUB_CLIENT_ID = "auth.oauth2.client.github.client-id=ui";

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withUserConfiguration(AuthZenConfig.class);

  // binds auth.oauth2.* the way OAuthSecurityConfig does when auth.type=OAUTH2
  private final ApplicationContextRunner oauthRunner = runner.withUserConfiguration(OAuthPropertiesConfig.class);

  @Configuration
  @EnableConfigurationProperties(OAuthProperties.class)
  static class OAuthPropertiesConfig {
  }

  private Logger logger;
  private ListAppender<ILoggingEvent> appender;

  @BeforeEach
  void attachAppender() {
    logger = (Logger) LoggerFactory.getLogger(AuthZenConfig.class);
    appender = new ListAppender<>();
    appender.start();
    logger.addAppender(appender);
  }

  @AfterEach
  void detachAppender() {
    logger.detachAppender(appender);
    appender.stop();
  }

  @Test
  @DisplayName("CFG-01")
  void shouldNotCreateBeansWhenDisabled() {
    runner.run(context -> assertThat(context)
        .hasNotFailed()
        .doesNotHaveBean(AuthZenClient.class)
        .doesNotHaveBean(AuthZenAccessEvaluator.class));

    runner.withPropertyValues("rbac.authzen.enabled=false", "rbac.authzen.url=http://localhost:1")
        .run(context -> assertThat(context)
            .hasNotFailed()
            .doesNotHaveBean(AuthZenClient.class)
            .doesNotHaveBean(AuthZenAccessEvaluator.class));
  }

  @Test
  void shouldCreateBeansWhenEnabled() {
    runner.withPropertyValues("rbac.authzen.enabled=true", "rbac.authzen.url=http://localhost:1")
        .run(context -> assertThat(context)
            .hasNotFailed()
            .hasSingleBean(AuthZenClient.class)
            .hasSingleBean(AuthZenAccessEvaluator.class));
  }

  @Test
  @DisplayName("CFG-02")
  void shouldFailWhenEnabledWithoutUrl() {
    runner.withPropertyValues("rbac.authzen.enabled=true")
        .run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure())
              .rootCause()
              .isInstanceOf(IllegalStateException.class)
              .hasMessage("rbac.authzen.url must be set when rbac.authzen.enabled=true");
        });
  }

  @ParameterizedTest
  @ValueSource(strings = {"true", "TRUE", "yes", "on", "1"})
  @DisplayName("CFG-19")
  void shouldEnableWithEveryBooleanTrueSpelling(String value) {
    runner.withPropertyValues("rbac.authzen.enabled=" + value, URL)
        .run(context -> assertThat(context)
            .hasNotFailed()
            .hasSingleBean(AuthZenClient.class)
            .hasSingleBean(AuthZenAccessEvaluator.class));
  }

  @ParameterizedTest
  @ValueSource(strings = {"false", "no", "off", "0"})
  @DisplayName("CFG-20")
  void shouldStayDisabledWithEveryBooleanFalseSpelling(String value) {
    runner.withPropertyValues("rbac.authzen.enabled=" + value, URL)
        .run(context -> assertThat(context)
            .hasNotFailed()
            .doesNotHaveBean(AuthZenClient.class)
            .doesNotHaveBean(AuthZenAccessEvaluator.class));
  }

  @Test
  @DisplayName("CFG-21")
  void shouldFailWhenEnabledIsNotBoolean() {
    runner.withPropertyValues("rbac.authzen.enabled=ture", URL)
        .run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure()).hasStackTraceContaining("rbac.authzen.enabled");
        });
  }

  static Stream<Arguments> severalLoginProviders() {
    return Stream.of(
        Arguments.of(List.of(KEYCLOAK_PROVIDER, KEYCLOAK_CLIENT_ID,
            "auth.oauth2.resource-server.jwt.jwk-set-uri=http://localhost:1/jwks"), "2 providers (keycloak, bearer)"),
        Arguments.of(List.of(KEYCLOAK_PROVIDER, KEYCLOAK_CLIENT_ID, GITHUB_PROVIDER, GITHUB_CLIENT_ID),
            "2 providers (github, keycloak)"));
  }

  @ParameterizedTest
  @MethodSource("severalLoginProviders")
  @DisplayName("CFG-16")
  void shouldRequireProviderPrefixDecisionWithSeveralLoginProviders(List<String> settings, String providers) {
    oauthRunner.withPropertyValues(ENABLED, URL, "auth.type=OAUTH2")
        .withPropertyValues(settings.toArray(String[]::new))
        .run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure())
              .rootCause()
              .isInstanceOf(IllegalStateException.class)
              .hasMessageStartingWith("rbac.authzen.subject.provider-prefix must be set")
              .hasMessageContaining(providers);
        });
  }

  @ParameterizedTest
  @ValueSource(strings = {"true", "false"})
  @DisplayName("CFG-17")
  void shouldStartWithSeveralLoginProvidersOnceProviderPrefixIsSet(String providerPrefix) {
    oauthRunner.withPropertyValues(ENABLED, URL, "auth.type=OAUTH2",
            KEYCLOAK_PROVIDER, KEYCLOAK_CLIENT_ID, GITHUB_PROVIDER, GITHUB_CLIENT_ID,
            "rbac.authzen.subject.provider-prefix=" + providerPrefix)
        .run(context -> assertThat(context).hasNotFailed().hasSingleBean(AuthZenAccessEvaluator.class));
  }

  @Test
  @DisplayName("CFG-18")
  void shouldStartWithSingleLoginProviderWithoutProviderPrefix() {
    oauthRunner.withPropertyValues(ENABLED, URL, "auth.type=OAUTH2", KEYCLOAK_PROVIDER, KEYCLOAK_CLIENT_ID)
        .run(context -> assertThat(context).hasNotFailed().hasSingleBean(AuthZenAccessEvaluator.class));
    oauthRunner.withPropertyValues(ENABLED, URL, "auth.type=OAUTH2",
            "auth.oauth2.resource-server.jwt.jwk-set-uri=http://localhost:1/jwks")
        .run(context -> assertThat(context).hasNotFailed().hasSingleBean(AuthZenAccessEvaluator.class));
    runner.withPropertyValues(ENABLED, URL, "auth.type=LDAP")
        .run(context -> assertThat(context).hasNotFailed().hasSingleBean(AuthZenAccessEvaluator.class));
  }

  @ParameterizedTest
  @ValueSource(strings = {"rbac.authzen.timeout", "rbac.authZen.timeout", "rbac.authzen.subject.claims[0]"})
  @DisplayName("CFG-22")
  void shouldRejectAuthZenSettingsInDynamicConfig(String key) {
    runner.withPropertyValues(ENABLED, URL)
        .withInitializer(ctx -> ctx.getEnvironment().getPropertySources().addFirst(
            new MapPropertySource(DynamicConfigOperations.DYNAMIC_PROPERTIES_SOURCE, Map.of(key, "10s"))))
        .run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure())
              .rootCause()
              .isInstanceOf(IllegalStateException.class)
              .hasMessageStartingWith("rbac.authzen must not be set in the dynamic config file");
        });
  }

  @Test
  @DisplayName("CFG-23")
  void shouldAcceptDynamicConfigWithoutAuthZenSettings() {
    runner.withPropertyValues(ENABLED, URL)
        .withInitializer(ctx -> ctx.getEnvironment().getPropertySources().addFirst(
            new MapPropertySource(DynamicConfigOperations.DYNAMIC_PROPERTIES_SOURCE,
                Map.of("kafka.clusters[0].name", "local", "rbac.roles[0].name", "admins"))))
        .run(context -> assertThat(context).hasNotFailed().hasSingleBean(AuthZenAccessEvaluator.class));
  }

  @Test
  @DisplayName("CFG-15")
  void shouldLogEffectiveSettingsOnceWithoutSecrets() {
    runner.withPropertyValues(
            "rbac.authzen.enabled=true",
            "rbac.authzen.url=https://pdp-user:pdp-password@pdp.example.com:8443/base?token=url-secret",
            "rbac.authzen.batch.size=20",
            "rbac.authzen.batch.concurrency=2",
            "rbac.authzen.cache.ttl=45s",
            "rbac.authzen.resource-id-template=kafka:{type}:{cluster}/{name}",
            "rbac.authzen.headers.X-Api-Key=header-secret")
        .run(context -> assertThat(context).hasNotFailed());

    List<String> infoLines = appender.list.stream()
        .filter(event -> event.getLevel() == Level.INFO)
        .map(ILoggingEvent::getFormattedMessage)
        .toList();
    assertThat(infoLines).hasSize(1);
    assertThat(infoLines.get(0))
        .contains("https://pdp.example.com:8443/base")
        .contains("size=20")
        .contains("concurrency=2")
        .contains("ttl=PT45S")
        .contains("kafka:{type}:{cluster}/{name}")
        .doesNotContain("pdp-user")
        .doesNotContain("pdp-password")
        .doesNotContain("url-secret")
        .doesNotContain("header-secret")
        .doesNotContain("X-Api-Key");
  }
}
