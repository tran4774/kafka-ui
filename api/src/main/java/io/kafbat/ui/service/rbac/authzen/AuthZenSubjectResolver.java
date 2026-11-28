package io.kafbat.ui.service.rbac.authzen;

import jakarta.annotation.Nullable;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import reactor.core.publisher.Mono;

/**
 * Builds the AuthZEN subject of the current request from the Spring Security {@link Authentication}.
 *
 * <p>The subject id is {@link Authentication#getName()}, or {@code <provider>:<name>} with
 * {@code rbac.authzen.subject.provider-prefix=true}, so that equal user names from different login providers stay
 * different subjects. The provider of a login is the OAuth2 client registration id, {@value #BEARER_PROVIDER} for a
 * bearer token of the resource server, and the auth type (e.g. {@code ldap}) otherwise.
 *
 * <p>Which claims travel to the PDP as subject properties is decided by {@code rbac.authzen.subject.claims}; the
 * pseudo-claims {@code authorities} and {@code provider} stand for the granted authorities and the login provider.
 */
public class AuthZenSubjectResolver {

  static final String AUTHORITIES_PSEUDO_CLAIM = "authorities";
  static final String PROVIDER_PSEUDO_CLAIM = "provider";
  /** Login provider of the bearer tokens (JWT or opaque) accepted by the resource server. */
  static final String BEARER_PROVIDER = "bearer";

  private final String type;
  private final List<String> claims;
  private final boolean providerPrefix;
  private final String defaultProvider;

  /**
   * Creates a resolver.
   *
   * @param subject         the {@code rbac.authzen.subject} settings
   * @param defaultProvider provider of logins that are neither OAuth2 logins nor bearer tokens: the lowercase auth
   *                        type, e.g. {@code ldap}
   */
  public AuthZenSubjectResolver(AuthZenProperties.Subject subject, String defaultProvider) {
    this.type = subject.getType();
    List<String> configured = subject.getClaims();
    this.claims = configured == null || configured.isEmpty() ? Collections.emptyList() : List.copyOf(configured);
    this.providerPrefix = Boolean.TRUE.equals(subject.getProviderPrefix());
    this.defaultProvider = defaultProvider;
  }

  /**
   * Resolves the subject of the current reactive security context; empty when nobody is authenticated.
   */
  public Mono<AuthZenModel.Subject> resolve() {
    return ReactiveSecurityContextHolder.getContext()
        .mapNotNull(SecurityContext::getAuthentication)
        .mapNotNull(this::fromAuthentication);
  }

  /**
   * The subject of the authentication, or null when nobody is authenticated.
   */
  @Nullable
  public AuthZenModel.Subject fromAuthentication(@Nullable Authentication auth) {
    if (auth == null || auth instanceof AnonymousAuthenticationToken || !auth.isAuthenticated()) {
      return null;
    }
    String name = auth.getName();
    if (name == null || name.isBlank()) {
      return null;
    }
    String provider = providerOf(auth);
    String id = providerPrefix ? provider + ":" + name : name;
    return new AuthZenModel.Subject(type, id, properties(auth, provider));
  }

  private String providerOf(Authentication auth) {
    if (auth instanceof OAuth2AuthenticationToken oauth2Login) {
      return oauth2Login.getAuthorizedClientRegistrationId();
    }
    if (auth instanceof JwtAuthenticationToken || auth instanceof BearerTokenAuthentication) {
      return BEARER_PROVIDER;
    }
    return defaultProvider;
  }

  private Map<String, Object> properties(Authentication auth, String provider) {
    if (claims.isEmpty()) {
      return Collections.emptyMap();
    }
    Map<String, Object> attributes = attributesOf(auth);
    Map<String, Object> properties = HashMap.newHashMap(claims.size());
    for (String claim : claims) {
      if (claim == null || claim.isBlank()) {
        continue;
      }
      Object value = switch (claim) {
        case AUTHORITIES_PSEUDO_CLAIM -> authorities(auth);
        case PROVIDER_PSEUDO_CLAIM -> provider;
        default -> attributes.get(claim);
      };
      if (value != null) {
        properties.put(claim, value);
      }
    }
    return properties;
  }

  /**
   * Authority strings in their original order, or null when there are none. Spring Security's authentication
   * factor markers (e.g. {@code FACTOR_BEARER}) say how the user logged in, not who they are, so they are left out.
   */
  @Nullable
  private static List<String> authorities(Authentication auth) {
    List<String> authorities = auth.getAuthorities().stream()
        .filter(authority -> !(authority instanceof FactorGrantedAuthority))
        .map(GrantedAuthority::getAuthority)
        .filter(Objects::nonNull)
        .toList();
    return authorities.isEmpty() ? null : authorities;
  }

  /**
   * Claims of the first matching source: a JWT, an opaque token introspection result, or the principal's attributes
   * (OIDC and plain OAuth2 users are {@link OAuth2AuthenticatedPrincipal} too).
   */
  private static Map<String, Object> attributesOf(Authentication auth) {
    if (auth instanceof JwtAuthenticationToken jwtAuth) {
      return jwtAuth.getToken().getClaims();
    }
    if (auth instanceof BearerTokenAuthentication bearerAuth) {
      return bearerAuth.getTokenAttributes();
    }
    if (auth.getPrincipal() instanceof OAuth2AuthenticatedPrincipal principal) {
      return principal.getAttributes();
    }
    return Collections.emptyMap();
  }
}
