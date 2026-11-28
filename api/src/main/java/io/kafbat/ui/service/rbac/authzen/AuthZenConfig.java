package io.kafbat.ui.service.rbac.authzen;

import io.kafbat.ui.config.auth.OAuthProperties;
import io.kafbat.ui.util.DynamicConfigOperations;
import jakarta.annotation.Nullable;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertySource;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.context.properties.source.ConfigurationPropertyState;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.PropertySource;

/**
 * Wires the AuthZEN policy enforcement point. Nothing is created unless {@code rbac.authzen.enabled} is true (see
 * {@link AuthZenEnabledCondition}).
 */
@Configuration
@Conditional(AuthZenEnabledCondition.class)
@EnableConfigurationProperties(AuthZenProperties.class)
@Slf4j
public class AuthZenConfig {

  private static final ConfigurationPropertyName AUTHZEN_PROPERTIES = ConfigurationPropertyName.of("rbac.authzen");

  @Bean
  public AuthZenClient authZenClient(AuthZenProperties props) {
    return new AuthZenClient(props);
  }

  @Bean
  public AuthZenAccessEvaluator authZenAccessEvaluator(AuthZenProperties props, AuthZenClient client,
                                                       ConfigurableEnvironment environment,
                                                       ObjectProvider<OAuthProperties> oauthProperties) {
    rejectDynamicConfig(environment);
    String authType = environment.getProperty("auth.type", "").toLowerCase(Locale.ROOT);
    requireProviderPrefixDecision(props.getSubject(), loginProviders(authType, oauthProperties.getIfAvailable()));
    log.info("AuthZEN access control enabled: pdp={}, batch(enabled={}, size={}, concurrency={}), "
            + "cache(enabled={}, ttl={}), resourceIdTemplate={}",
        withoutCredentials(props.getUrl()),
        props.getBatch().isEnabled(), props.getBatch().getSize(), props.getBatch().getConcurrency(),
        props.getCache().isEnabled(), props.getCache().getTtl(),
        props.getResourceIdTemplate());
    return new AuthZenAccessEvaluator(
        props,
        client,
        new AuthZenRequestMapper(props.getParsedResourceIdTemplate()),
        new AuthZenSubjectResolver(props.getSubject(), authType));
  }

  /**
   * Saving the configuration from the UI rewrites the dynamic config file without {@code rbac.authzen}: AuthZEN would
   * silently be off after the next restart, so its settings must live in the main configuration.
   */
  static void rejectDynamicConfig(ConfigurableEnvironment environment) {
    PropertySource<?> dynamicConfig =
        environment.getPropertySources().get(DynamicConfigOperations.DYNAMIC_PROPERTIES_SOURCE);
    if (dynamicConfig == null) {
      return;
    }
    for (ConfigurationPropertySource source : ConfigurationPropertySources.from(dynamicConfig)) {
      if (source.containsDescendantOf(AUTHZEN_PROPERTIES) == ConfigurationPropertyState.PRESENT) {
        throw new IllegalStateException("rbac.authzen must not be set in the dynamic config file: saving the "
            + "configuration from the UI rewrites that file without it. Move rbac.authzen to the main configuration "
            + "(application config file or environment variables)");
      }
    }
  }

  /**
   * The providers users log in with: the OAuth2 client registrations and the resource server (bearer tokens) with
   * {@code auth.type=OAUTH2}, the auth type itself otherwise.
   */
  static List<String> loginProviders(String authType, @Nullable OAuthProperties oauth) {
    if (!"oauth2".equals(authType) || oauth == null) {
      return List.of(authType);
    }
    List<String> providers = new ArrayList<>(oauth.getClient().keySet());
    providers.sort(null); // natural order: a stable startup message
    var resourceServer = oauth.getResourceServer();
    // same rule as OAuthSecurityConfig: a resource server needs a JWK set URI or an introspection URI
    if (resourceServer != null && (resourceServer.getJwt().getJwkSetUri() != null
        || resourceServer.getOpaquetoken().getIntrospectionUri() != null)) {
      providers.add(AuthZenSubjectResolver.BEARER_PROVIDER);
    }
    return Collections.unmodifiableList(providers);
  }

  /**
   * With several login providers, equal user names may be different people: the operator has to say whether subject
   * ids carry the provider.
   */
  static void requireProviderPrefixDecision(AuthZenProperties.Subject subject, List<String> providers) {
    if (providers.size() > 1 && subject.getProviderPrefix() == null) {
      throw new IllegalStateException(("rbac.authzen.subject.provider-prefix must be set: users log in through %d "
          + "providers (%s) and users with the same name would be the same AuthZEN subject. Set it to true to send "
          + "'<provider>:<name>' as the subject id, or to false if a name is the same person in every provider")
          .formatted(providers.size(), String.join(", ", providers)));
    }
  }

  /**
   * Scheme, host, port and path only: user info and query may carry credentials.
   */
  private static String withoutCredentials(String url) {
    URI uri = URI.create(url);
    return uri.getScheme() + "://" + uri.getHost() + (uri.getPort() >= 0 ? ":" + uri.getPort() : "")
        + (uri.getPath() == null ? "" : uri.getPath());
  }
}
