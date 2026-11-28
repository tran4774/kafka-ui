package io.kafbat.ui.config.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerProperties;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

class JwtAuthenticationConvertersTest {

  private static final Jwt JWT = Jwt.withTokenValue("token")
      .header("alg", "RS256")
      .subject("3f1c2b4e-1111-4222-8333-944455556666")
      .claim("preferred_username", "alice")
      .claim("roles", List.of("kafka-admin", "kafka-viewer"))
      .claim("scope", "openid email")
      .issuedAt(Instant.now())
      .expiresAt(Instant.now().plusSeconds(60))
      .build();

  @Test
  void shouldUseConfiguredPrincipalAndAuthoritiesClaims() {
    var jwt = new OAuth2ResourceServerProperties.Jwt();
    jwt.setPrincipalClaimName("preferred_username");
    jwt.setAuthoritiesClaimName("roles");
    jwt.setAuthorityPrefix("");

    var token = JwtAuthenticationConverters.fromProperties(jwt).convert(JWT);

    assertThat(token.getName()).isEqualTo("alice");
    assertThat(token.getAuthorities())
        .filteredOn(authority -> !(authority instanceof FactorGrantedAuthority)) // Spring Security adds FACTOR_BEARER
        .extracting(GrantedAuthority::getAuthority)
        .containsExactly("kafka-admin", "kafka-viewer");
  }

  @Test
  void shouldFallBackToSpringDefaultsWhenNothingIsConfigured() {
    var token = JwtAuthenticationConverters.fromProperties(new OAuth2ResourceServerProperties.Jwt()).convert(JWT);

    assertThat(token.getName()).isEqualTo("3f1c2b4e-1111-4222-8333-944455556666");
    assertThat(token.getAuthorities())
        .filteredOn(authority -> !(authority instanceof FactorGrantedAuthority))
        .extracting(GrantedAuthority::getAuthority)
        .containsExactly("SCOPE_openid", "SCOPE_email");
  }
}
