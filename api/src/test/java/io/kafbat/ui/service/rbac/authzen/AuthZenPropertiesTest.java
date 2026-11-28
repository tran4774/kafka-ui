package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.kafbat.ui.config.ClustersProperties;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

class AuthZenPropertiesTest {

  private static final String PLAIN_HTTP_WARN =
      "AuthZEN PDP url uses plain HTTP; decisions can be tampered with in transit";
  private static final String TLS_DISABLED_WARN = "AuthZEN PDP TLS verification is disabled";

  private Logger logger;
  private ListAppender<ILoggingEvent> appender;

  @BeforeEach
  void attachAppender() {
    logger = (Logger) LoggerFactory.getLogger(AuthZenProperties.class);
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
  void shouldExposeDocumentedDefaults() {
    AuthZenProperties props = new AuthZenProperties();

    assertThat(props.isEnabled()).isFalse();
    assertThat(props.getUrl()).isNull();
    assertThat(props.getEvaluationPath()).isEqualTo("/access/v1/evaluation");
    assertThat(props.getEvaluationsPath()).isEqualTo("/access/v1/evaluations");
    assertThat(props.getBatch().isEnabled()).isTrue();
    assertThat(props.getBatch().getSize()).isEqualTo(50);
    assertThat(props.getBatch().getConcurrency()).isEqualTo(4);
    assertThat(props.getTimeout()).isEqualTo(Duration.ofSeconds(5));
    assertThat(props.getResourceIdTemplate()).isEqualTo("{cluster}/{name}");
    assertThat(props.getSubject().getType()).isEqualTo("user");
    assertThat(props.getSubject().getClaims()).isEmpty();
    assertThat(props.getCache().isEnabled()).isTrue();
    assertThat(props.getCache().getTtl()).isEqualTo(Duration.ofSeconds(30));
    assertThat(props.getCache().getMaxSize()).isEqualTo(10_000);
    assertThat(props.getOauth2()).isNull();
    assertThat(props.getHeaders()).isEmpty();
    assertThat(props.getTruststore()).isNull();
    assertThat(props.getKeystore()).isNull();
  }

  @Test
  void shouldDoNothingWhenDisabled() {
    AuthZenProperties props = new AuthZenProperties();
    props.setEnabled(false);
    props.setUrl("not a url");
    props.setEvaluationPath("no-slash");
    props.setResourceIdTemplate("{foo");
    props.getBatch().setSize(0);

    assertThatCode(props::validate).doesNotThrowAnyException();
    assertThat(appender.list).isEmpty();
  }

  @Test
  void shouldAcceptMinimalValidConfig() {
    AuthZenProperties props = enabledProps();

    assertThatCode(props::validate).doesNotThrowAnyException();
    assertThat(warnMessages()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "  "})
  @DisplayName("CFG-02")
  void shouldFailWhenUrlBlank(String url) {
    AuthZenProperties props = enabledProps();
    props.setUrl(url);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("rbac.authzen.url must be set when rbac.authzen.enabled=true");
  }

  @Test
  @DisplayName("CFG-02")
  void shouldFailWhenUrlNull() {
    AuthZenProperties props = enabledProps();
    props.setUrl(null);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("rbac.authzen.url must be set when rbac.authzen.enabled=true");
  }

  @ParameterizedTest
  @ValueSource(strings = {"pdp.local", "ftp://pdp.local", "http://", "https:///path", "http://bad host", "//pdp.local"})
  @DisplayName("CFG-03")
  void shouldFailWhenUrlNotAbsoluteHttp(String url) {
    AuthZenProperties props = enabledProps();
    props.setUrl(url);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("rbac.authzen.url must be an absolute http(s) URL");
  }

  @ParameterizedTest
  @ValueSource(strings = {"https://pdp.local", "https://pdp.local:8443/base", "HTTPS://PDP.LOCAL", "http://localhost:8080"})
  void shouldAcceptAbsoluteHttpUrls(String url) {
    AuthZenProperties props = enabledProps();
    props.setUrl(url);

    assertThatCode(props::validate).doesNotThrowAnyException();
  }

  @ParameterizedTest
  @ValueSource(strings = {"access/v1/evaluation", "", " "})
  @DisplayName("CFG-04")
  void shouldFailWhenEvaluationPathInvalid(String path) {
    AuthZenProperties props = enabledProps();
    props.setEvaluationPath(path);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rbac.authzen.evaluation-path")
        .hasMessageContaining("must start with '/'");
  }

  @Test
  @DisplayName("CFG-04")
  void shouldFailWhenEvaluationsPathInvalid() {
    AuthZenProperties props = enabledProps();
    props.setEvaluationsPath("access/v1/evaluations");

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rbac.authzen.evaluations-path")
        .hasMessageContaining("must start with '/'");
  }

  @Test
  @DisplayName("CFG-04")
  void shouldFailWhenEvaluationPathNull() {
    AuthZenProperties props = enabledProps();
    props.setEvaluationPath(null);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rbac.authzen.evaluation-path");
  }

  @Test
  @DisplayName("CFG-05")
  void shouldFailWhenTemplateHasUnknownPlaceholder() {
    AuthZenProperties props = enabledProps();
    props.setResourceIdTemplate("{cluster}/{foo}");

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rbac.authzen.resource-id-template")
        .hasMessageContaining("unknown placeholder {foo}")
        .hasCauseInstanceOf(IllegalArgumentException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "  ", "static", "{cluster", "cluster}", "{{cluster}}"})
  @DisplayName("CFG-06")
  void shouldFailWhenTemplateMalformed(String template) {
    AuthZenProperties props = enabledProps();
    props.setResourceIdTemplate(template);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rbac.authzen.resource-id-template");
  }

  @Test
  void shouldExposeParsedTemplate() {
    AuthZenProperties props = enabledProps();
    props.setResourceIdTemplate("{type}:{cluster}/{name}");
    props.validate();

    assertThat(props.getParsedResourceIdTemplate().render("topic", "local", "orders"))
        .isEqualTo("topic:local/orders");
  }

  @Test
  void shouldParseTemplateLazilyAndFollowChanges() {
    AuthZenProperties props = new AuthZenProperties();

    assertThat(props.getParsedResourceIdTemplate().render("topic", "local", "orders"))
        .isEqualTo("local/orders");

    props.setResourceIdTemplate("{type}:{cluster}");

    assertThat(props.getParsedResourceIdTemplate().render("topic", "local", "orders"))
        .isEqualTo("topic:local");
  }

  @ParameterizedTest
  @ValueSource(strings = {"tokenUrl", "clientId", "clientSecret", "tokenUrl+clientId", "clientId+clientSecret",
      "tokenUrl+clientSecret"})
  @DisplayName("CFG-07")
  void shouldFailWhenOauth2PartiallyConfigured(String configured) {
    ClustersProperties.OauthConfig oauth = new ClustersProperties.OauthConfig();
    List<String> fields = List.of(configured.split("\\+"));
    if (fields.contains("tokenUrl")) {
      oauth.setTokenUrl("https://idp.local/token");
    }
    if (fields.contains("clientId")) {
      oauth.setClientId("kafbat");
    }
    if (fields.contains("clientSecret")) {
      oauth.setClientSecret("s3cr3t");
    }
    AuthZenProperties props = enabledProps();
    props.setOauth2(oauth);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("rbac.authzen.oauth2 requires token-url, client-id and client-secret");
  }

  @Test
  @DisplayName("CFG-07")
  void shouldTreatBlankValuesAsMissingForOauth2() {
    ClustersProperties.OauthConfig oauth = fullOauth();
    oauth.setClientSecret("  ");
    AuthZenProperties props = enabledProps();
    props.setOauth2(oauth);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("rbac.authzen.oauth2 requires token-url, client-id and client-secret");
  }

  @Test
  void shouldAcceptFullOauth2() {
    AuthZenProperties props = enabledProps();
    props.setOauth2(fullOauth());

    assertThatCode(props::validate).doesNotThrowAnyException();
  }

  @Test
  void shouldAcceptOauth2WhenAllBlank() {
    AuthZenProperties props = enabledProps();
    props.setOauth2(new ClustersProperties.OauthConfig());

    assertThatCode(props::validate).doesNotThrowAnyException();
  }

  @Test
  @DisplayName("CFG-08")
  void shouldFailWhenBatchSizeBelowOne() {
    assertInvalid(p -> p.getBatch().setSize(0), "rbac.authzen.batch.size");
  }

  @Test
  @DisplayName("CFG-08")
  void shouldFailWhenBatchConcurrencyBelowOne() {
    assertInvalid(p -> p.getBatch().setConcurrency(0), "rbac.authzen.batch.concurrency");
  }

  @Test
  @DisplayName("CFG-08")
  void shouldFailWhenTimeoutNotPositive() {
    assertInvalid(p -> p.setTimeout(Duration.ZERO), "rbac.authzen.timeout");
    assertInvalid(p -> p.setTimeout(Duration.ofMillis(-1)), "rbac.authzen.timeout");
    assertInvalid(p -> p.setTimeout(null), "rbac.authzen.timeout");
  }

  @Test
  @DisplayName("CFG-08")
  void shouldFailWhenCacheTtlNotPositiveAndCacheEnabled() {
    assertInvalid(p -> p.getCache().setTtl(Duration.ZERO), "rbac.authzen.cache.ttl");
    assertInvalid(p -> p.getCache().setTtl(Duration.ofSeconds(-1)), "rbac.authzen.cache.ttl");
  }

  @Test
  @DisplayName("CFG-08")
  void shouldFailWhenCacheMaxSizeBelowOneAndCacheEnabled() {
    assertInvalid(p -> p.getCache().setMaxSize(0), "rbac.authzen.cache.max-size");
  }

  @Test
  @DisplayName("CFG-08")
  void shouldIgnoreCacheLimitsWhenCacheDisabled() {
    AuthZenProperties props = enabledProps();
    props.getCache().setEnabled(false);
    props.getCache().setTtl(Duration.ZERO);
    props.getCache().setMaxSize(0);

    assertThatCode(props::validate).doesNotThrowAnyException();
  }

  @Test
  void shouldValidateBatchLimitsEvenWhenBatchDisabled() {
    AuthZenProperties props = enabledProps();
    props.getBatch().setEnabled(false);
    props.getBatch().setSize(0);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("rbac.authzen.batch.size");
  }

  @Test
  @DisplayName("CFG-09")
  void shouldWarnWhenUrlUsesPlainHttp() {
    AuthZenProperties props = enabledProps();
    props.setUrl("http://pdp.local:8080");

    assertThatCode(props::validate).doesNotThrowAnyException();

    assertThat(warnMessages()).containsExactly(PLAIN_HTTP_WARN);
  }

  @Test
  void shouldNotWarnWhenUrlUsesHttps() {
    AuthZenProperties props = enabledProps();
    props.setUrl("https://pdp.local");

    props.validate();

    assertThat(warnMessages()).isEmpty();
  }

  @Test
  @DisplayName("CFG-10")
  void shouldWarnWhenTlsVerificationDisabled() {
    ClustersProperties.TruststoreConfig truststore = new ClustersProperties.TruststoreConfig();
    truststore.setVerify(false);
    AuthZenProperties props = enabledProps();
    props.setTruststore(truststore);

    assertThatCode(props::validate).doesNotThrowAnyException();

    assertThat(warnMessages()).containsExactly(TLS_DISABLED_WARN);
  }

  @Test
  void shouldNotWarnWhenTruststoreVerifies() {
    AuthZenProperties props = enabledProps();
    props.setTruststore(new ClustersProperties.TruststoreConfig());

    props.validate();

    assertThat(warnMessages()).isEmpty();
  }

  @Test
  void shouldEmitBothWarningsWhenPlainHttpAndTlsVerificationDisabled() {
    ClustersProperties.TruststoreConfig truststore = new ClustersProperties.TruststoreConfig();
    truststore.setVerify(false);
    AuthZenProperties props = enabledProps();
    props.setUrl("http://pdp.local");
    props.setTruststore(truststore);

    props.validate();

    assertThat(warnMessages()).containsExactlyInAnyOrder(PLAIN_HTTP_WARN, TLS_DISABLED_WARN);
  }

  @Test
  @DisplayName("CFG-13")
  void shouldNotLeakSecretsOrHeaderValuesInToString() {
    ClustersProperties.OauthConfig oauth = fullOauth();
    oauth.setClientSecret("super-secret-client-value");
    ClustersProperties.TruststoreConfig truststore = new ClustersProperties.TruststoreConfig();
    truststore.setTruststorePassword("truststore-password-value");
    ClustersProperties.KeystoreConfig keystore = new ClustersProperties.KeystoreConfig();
    keystore.setKeystorePassword("keystore-password-value");
    AuthZenProperties props = enabledProps();
    props.setOauth2(oauth);
    props.setTruststore(truststore);
    props.setKeystore(keystore);
    props.setHeaders(Map.of("X-Api-Key", "header-secret-value"));

    String text = props.toString();

    assertThat(text)
        .contains("https://pdp.local")
        .doesNotContain("super-secret-client-value")
        .doesNotContain("truststore-password-value")
        .doesNotContain("keystore-password-value")
        .doesNotContain("header-secret-value");
  }

  @Test
  void shouldBindKebabCaseKeys() {
    Map<String, Object> source = Map.ofEntries(
        Map.entry("rbac.authzen.enabled", "true"),
        Map.entry("rbac.authzen.url", "https://pdp.local"),
        Map.entry("rbac.authzen.evaluation-path", "/v2/evaluation"),
        Map.entry("rbac.authzen.evaluations-path", "/v2/evaluations"),
        Map.entry("rbac.authzen.resource-id-template", "{type}:{cluster}/{name}"),
        Map.entry("rbac.authzen.batch.enabled", "false"),
        Map.entry("rbac.authzen.batch.size", "10"),
        Map.entry("rbac.authzen.batch.concurrency", "2"),
        Map.entry("rbac.authzen.timeout", "2s"),
        Map.entry("rbac.authzen.cache.enabled", "false"),
        Map.entry("rbac.authzen.cache.ttl", "1m"),
        Map.entry("rbac.authzen.cache.max-size", "77"),
        Map.entry("rbac.authzen.oauth2.token-url", "https://idp.local/token"),
        Map.entry("rbac.authzen.oauth2.client-id", "kafbat"),
        Map.entry("rbac.authzen.oauth2.client-secret", "s3cr3t"),
        Map.entry("rbac.authzen.headers.X-Api-Key", "k"),
        Map.entry("rbac.authzen.subject.type", "service"),
        Map.entry("rbac.authzen.subject.claims[0]", "email"),
        Map.entry("rbac.authzen.subject.claims[1]", "authorities"),
        Map.entry("rbac.authzen.truststore.truststore-location", "/tmp/ts.jks"),
        Map.entry("rbac.authzen.truststore.verify", "false"),
        Map.entry("rbac.authzen.keystore.keystore-location", "/tmp/ks.jks")
    );

    AuthZenProperties props = new Binder(new MapConfigurationPropertySource(source))
        .bind("rbac.authzen", AuthZenProperties.class)
        .get();

    assertThat(props.isEnabled()).isTrue();
    assertThat(props.getUrl()).isEqualTo("https://pdp.local");
    assertThat(props.getEvaluationPath()).isEqualTo("/v2/evaluation");
    assertThat(props.getEvaluationsPath()).isEqualTo("/v2/evaluations");
    assertThat(props.getResourceIdTemplate()).isEqualTo("{type}:{cluster}/{name}");
    assertThat(props.getBatch().isEnabled()).isFalse();
    assertThat(props.getBatch().getSize()).isEqualTo(10);
    assertThat(props.getBatch().getConcurrency()).isEqualTo(2);
    assertThat(props.getTimeout()).isEqualTo(Duration.ofSeconds(2));
    assertThat(props.getCache().isEnabled()).isFalse();
    assertThat(props.getCache().getTtl()).isEqualTo(Duration.ofMinutes(1));
    assertThat(props.getCache().getMaxSize()).isEqualTo(77);
    assertThat(props.getOauth2().getTokenUrl()).isEqualTo("https://idp.local/token");
    assertThat(props.getOauth2().getClientId()).isEqualTo("kafbat");
    assertThat(props.getOauth2().getClientSecret()).isEqualTo("s3cr3t");
    assertThat(props.getHeaders()).containsEntry("X-Api-Key", "k");
    assertThat(props.getSubject().getType()).isEqualTo("service");
    assertThat(props.getSubject().getClaims()).containsExactly("email", "authorities");
    assertThat(props.getTruststore().getTruststoreLocation()).isEqualTo("/tmp/ts.jks");
    assertThat(props.getTruststore().isVerify()).isFalse();
    assertThat(props.getKeystore().getKeystoreLocation()).isEqualTo("/tmp/ks.jks");
    assertThatCode(props::validate).doesNotThrowAnyException();
  }

  @Test
  void shouldKeepDefaultsWhenOnlySomeKeysBound() {
    Map<String, Object> source = Map.of("rbac.authzen.url", "https://pdp.local");

    AuthZenProperties props = new Binder(new MapConfigurationPropertySource(source))
        .bind("rbac.authzen", AuthZenProperties.class)
        .get();

    assertThat(props.isEnabled()).isFalse();
    assertThat(props.getBatch().getSize()).isEqualTo(50);
    assertThat(props.getCache().getTtl()).isEqualTo(Duration.ofSeconds(30));
    assertThat(props.getOauth2()).isNull();
  }

  private void assertInvalid(Consumer<AuthZenProperties> mutation, String expectedKey) {
    AuthZenProperties props = enabledProps();
    mutation.accept(props);

    assertThatThrownBy(props::validate)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining(expectedKey);
  }

  private List<String> warnMessages() {
    return appender.list.stream()
        .filter(e -> e.getLevel() == Level.WARN)
        .map(ILoggingEvent::getFormattedMessage)
        .toList();
  }

  private static AuthZenProperties enabledProps() {
    AuthZenProperties props = new AuthZenProperties();
    props.setEnabled(true);
    props.setUrl("https://pdp.local");
    return props;
  }

  private static ClustersProperties.OauthConfig fullOauth() {
    ClustersProperties.OauthConfig oauth = new ClustersProperties.OauthConfig();
    oauth.setTokenUrl("https://idp.local/token");
    oauth.setClientId("kafbat");
    oauth.setClientSecret("s3cr3t");
    return oauth;
  }
}
