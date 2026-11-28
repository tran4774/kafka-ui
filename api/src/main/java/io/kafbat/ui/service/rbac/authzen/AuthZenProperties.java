package io.kafbat.ui.service.rbac.authzen;

import io.kafbat.ui.config.ClustersProperties;
import jakarta.annotation.Nullable;
import jakarta.annotation.PostConstruct;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import lombok.AccessLevel;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.Setter;
import lombok.ToString;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.StringUtils;

/**
 * Settings of the OpenID AuthZEN 1.0 policy enforcement point ({@code rbac.authzen.*}).
 */
@ConfigurationProperties("rbac.authzen")
@Data
@Slf4j
public class AuthZenProperties {

  boolean enabled;

  String url;

  String evaluationPath = "/access/v1/evaluation";
  String evaluationsPath = "/access/v1/evaluations";

  Batch batch = new Batch();

  Duration timeout = Duration.ofSeconds(5);

  String resourceIdTemplate = "{cluster}/{name}";

  Subject subject = new Subject();

  Cache cache = new Cache();

  @Nullable
  ClustersProperties.OauthConfig oauth2;

  @ToString.Exclude
  Map<String, String> headers = new HashMap<>();

  @Nullable
  ClustersProperties.TruststoreConfig truststore;

  @Nullable
  ClustersProperties.KeystoreConfig keystore;

  @Setter(AccessLevel.NONE)
  @ToString.Exclude
  @EqualsAndHashCode.Exclude
  private volatile ResourceIdTemplate parsedResourceIdTemplate;

  @Data
  public static class Batch {
    boolean enabled = true;
    int size = 50;
    int concurrency = 4;
  }

  @Data
  public static class Subject {
    String type = "user";
    List<String> claims = new ArrayList<>();
    /**
     * Whether the subject id is {@code <provider>:<name>} instead of the bare user name. May stay unset only when
     * users log in through a single provider; see {@link AuthZenSubjectResolver}.
     */
    @Nullable
    Boolean providerPrefix;
  }

  @Data
  public static class Cache {
    boolean enabled = true;
    Duration ttl = Duration.ofSeconds(30);
    int maxSize = 10_000;
  }

  /**
   * Returns the parsed {@link #getResourceIdTemplate()}. Parsed once and reused until the template string changes.
   *
   * @throws IllegalArgumentException if the template is invalid (never the case after {@link #validate()} passed)
   */
  public ResourceIdTemplate getParsedResourceIdTemplate() {
    ResourceIdTemplate parsed = parsedResourceIdTemplate;
    if (parsed == null || !parsed.toString().equals(resourceIdTemplate)) {
      parsed = ResourceIdTemplate.parse(resourceIdTemplate);
      parsedResourceIdTemplate = parsed;
    }
    return parsed;
  }

  @PostConstruct
  public void validate() {
    if (!enabled) {
      return;
    }
    validateUrl();
    validatePath("rbac.authzen.evaluation-path", evaluationPath);
    validatePath("rbac.authzen.evaluations-path", evaluationsPath);
    validateResourceIdTemplate();
    validateOauth2();
    validateLimits();

    warnAboutInsecureSettings();
  }

  private void warnAboutInsecureSettings() {
    if ("http".equalsIgnoreCase(URI.create(url).getScheme())) {
      log.warn("AuthZEN PDP url uses plain HTTP; decisions can be tampered with in transit");
    }
    if (truststore != null && !truststore.isVerify()) {
      log.warn("AuthZEN PDP TLS verification is disabled");
    }
  }

  private void validateUrl() {
    if (!StringUtils.hasText(url)) {
      throw new IllegalStateException("rbac.authzen.url must be set when rbac.authzen.enabled=true");
    }
    URI uri;
    try {
      uri = URI.create(url);
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException("rbac.authzen.url must be an absolute http(s) URL", e);
    }
    boolean httpScheme = "http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme());
    if (!httpScheme || !StringUtils.hasText(uri.getHost())) {
      throw new IllegalStateException("rbac.authzen.url must be an absolute http(s) URL");
    }
  }

  private static void validatePath(String key, @Nullable String path) {
    if (path == null || !path.startsWith("/")) {
      throw new IllegalStateException(key + " must start with '/'");
    }
  }

  private void validateResourceIdTemplate() {
    try {
      parsedResourceIdTemplate = ResourceIdTemplate.parse(resourceIdTemplate);
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException("rbac.authzen.resource-id-template is invalid: " + e.getMessage(), e);
    }
  }

  private void validateOauth2() {
    if (oauth2 == null) {
      return;
    }
    int configured = (StringUtils.hasText(oauth2.getTokenUrl()) ? 1 : 0)
        + (StringUtils.hasText(oauth2.getClientId()) ? 1 : 0)
        + (StringUtils.hasText(oauth2.getClientSecret()) ? 1 : 0);
    if (configured != 0 && configured != 3) {
      throw new IllegalStateException("rbac.authzen.oauth2 requires token-url, client-id and client-secret");
    }
  }

  private void validateLimits() {
    if (batch.getSize() < 1) {
      throw new IllegalStateException("rbac.authzen.batch.size must be >= 1");
    }
    if (batch.getConcurrency() < 1) {
      throw new IllegalStateException("rbac.authzen.batch.concurrency must be >= 1");
    }
    if (timeout == null || timeout.isZero() || timeout.isNegative()) {
      throw new IllegalStateException("rbac.authzen.timeout must be a positive duration");
    }
    if (cache.isEnabled()) {
      if (cache.getTtl() == null || cache.getTtl().isZero() || cache.getTtl().isNegative()) {
        throw new IllegalStateException("rbac.authzen.cache.ttl must be a positive duration");
      }
      if (cache.getMaxSize() < 1) {
        throw new IllegalStateException("rbac.authzen.cache.max-size must be >= 1");
      }
    }
  }
}
