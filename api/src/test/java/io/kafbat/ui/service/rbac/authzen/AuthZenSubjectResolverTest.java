package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.annotation.Nullable;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionAuthenticatedPrincipal;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class AuthZenSubjectResolverTest {

  private static final String SUBJECT_UUID = "5a3a4d52-2c0e-4a3b-8c53-6c8b2f0d9b11";

  private static AuthZenSubjectResolver resolverWithClaims(String... claims) {
    AuthZenProperties.Subject config = new AuthZenProperties.Subject();
    config.setClaims(List.of(claims));
    return new AuthZenSubjectResolver(config, "login_form");
  }

  private static AuthZenSubjectResolver resolver(@Nullable Boolean providerPrefix, String defaultProvider,
                                                 String... claims) {
    AuthZenProperties.Subject config = new AuthZenProperties.Subject();
    config.setClaims(List.of(claims));
    config.setProviderPrefix(providerPrefix);
    return new AuthZenSubjectResolver(config, defaultProvider);
  }

  private static OAuth2AuthenticationToken oidcAuthentication() {
    OidcIdToken idToken = OidcIdToken.withTokenValue("id-token")
        .issuedAt(Instant.now())
        .expiresAt(Instant.now().plusSeconds(60))
        .subject(SUBJECT_UUID)
        .claim("preferred_username", "alice")
        .claim("email", "alice@example.com")
        .build();
    DefaultOidcUser user =
        new DefaultOidcUser(AuthorityUtils.createAuthorityList("ROLE_USER"), idToken, "preferred_username");
    return new OAuth2AuthenticationToken(user, user.getAuthorities(), "keycloak");
  }

  private static Jwt jwt() {
    return Jwt.withTokenValue("jwt-token")
        .header("alg", "RS256")
        .subject(SUBJECT_UUID)
        .claim("preferred_username", "alice")
        .claim("email", "alice@example.com")
        .claim("roles", List.of("kafka-admin"))
        .build();
  }

  private static BearerTokenAuthentication opaqueAuthentication(Map<String, Object> attributes) {
    var principal =
        new OAuth2IntrospectionAuthenticatedPrincipal(attributes, AuthorityUtils.createAuthorityList("SCOPE_read"));
    var token = new OAuth2AccessToken(
        OAuth2AccessToken.TokenType.BEARER, "opaque-token", Instant.now(), Instant.now().plusSeconds(60));
    return new BearerTokenAuthentication(principal, token, principal.getAuthorities());
  }

  @Test
  @DisplayName("SUB-01")
  void shouldResolveOidcUser() {
    Optional<AuthZenModel.Subject> subject =
        resolverWithClaims("email").fromAuthentication(oidcAuthentication());

    assertThat(subject).contains(
        new AuthZenModel.Subject("user", "alice", Map.of("email", "alice@example.com")));
  }

  @Test
  @DisplayName("SUB-01")
  void shouldUseConfiguredSubjectType() {
    AuthZenProperties.Subject config = new AuthZenProperties.Subject();
    config.setType("service");

    Optional<AuthZenModel.Subject> subject =
        new AuthZenSubjectResolver(config, "oauth2").fromAuthentication(oidcAuthentication());

    assertThat(subject).contains(new AuthZenModel.Subject("service", "alice", Map.of()));
  }

  @Test
  @DisplayName("SUB-08")
  void shouldPrefixOauth2LoginWithRegistrationId() {
    var user = new DefaultOAuth2User(
        AuthorityUtils.createAuthorityList("ROLE_USER"), Map.of("login", "alice"), "login");
    var githubLogin = new OAuth2AuthenticationToken(user, user.getAuthorities(), "github");

    AuthZenSubjectResolver resolver = resolver(true, "oauth2", "provider");

    assertThat(resolver.fromAuthentication(githubLogin)).contains(
        new AuthZenModel.Subject("user", "github:alice", Map.of("provider", "github")));
    assertThat(resolver.fromAuthentication(oidcAuthentication())).contains(
        new AuthZenModel.Subject("user", "keycloak:alice", Map.of("provider", "keycloak")));
  }

  @Test
  @DisplayName("SUB-09")
  void shouldPrefixBearerTokens() {
    var jwtAuth = new JwtAuthenticationToken(jwt(), List.of(), "alice");
    var opaqueAuth = opaqueAuthentication(Map.of("sub", "u1"));

    AuthZenSubjectResolver resolver = resolver(true, "oauth2");

    assertThat(resolver.fromAuthentication(jwtAuth)).hasValueSatisfying(
        s -> assertThat(s.id()).isEqualTo("bearer:alice"));
    assertThat(resolver.fromAuthentication(opaqueAuth)).hasValueSatisfying(
        s -> assertThat(s.id()).isEqualTo("bearer:u1"));
  }

  @Test
  @DisplayName("SUB-10")
  void shouldUseAuthTypeAsProviderOfOtherLogins() {
    var ldapAuth = UsernamePasswordAuthenticationToken.authenticated("alice", "n/a", List.of());

    assertThat(resolver(null, "ldap", "provider").fromAuthentication(ldapAuth)).contains(
        new AuthZenModel.Subject("user", "alice", Map.of("provider", "ldap")));
    assertThat(resolver(true, "ldap").fromAuthentication(ldapAuth)).contains(
        new AuthZenModel.Subject("user", "ldap:alice", Map.of()));
  }

  @Test
  @DisplayName("SUB-11")
  void shouldKeepPlainNamesWithoutProviderPrefix() {
    var jwtAuth = new JwtAuthenticationToken(jwt(), List.of(), "alice");

    assertThat(resolver(null, "oauth2").fromAuthentication(oidcAuthentication())).contains(
        new AuthZenModel.Subject("user", "alice", Map.of()));
    assertThat(resolver(false, "oauth2").fromAuthentication(jwtAuth)).contains(
        new AuthZenModel.Subject("user", "alice", Map.of()));
  }

  @Test
  @DisplayName("SUB-10: the provider pseudo-claim wins over a token claim of the same name")
  void shouldPreferProviderPseudoClaim() {
    Jwt jwt = Jwt.withTokenValue("jwt-token").header("alg", "RS256").subject("alice")
        .claim("provider", "forged").build();

    assertThat(resolver(null, "oauth2", "provider").fromAuthentication(new JwtAuthenticationToken(jwt, List.of())))
        .contains(new AuthZenModel.Subject("user", "alice", Map.of("provider", "bearer")));
  }

  @Test
  @DisplayName("SUB-02")
  void shouldUsePrincipalClaimForJwt() {
    Jwt jwt = jwt();

    var withPrincipalClaim = new JwtAuthenticationToken(jwt, List.of(), "alice");
    var withDefaultName = new JwtAuthenticationToken(jwt, List.of());

    AuthZenSubjectResolver resolver = resolverWithClaims("email");
    assertThat(resolver.fromAuthentication(withPrincipalClaim)).contains(
        new AuthZenModel.Subject("user", "alice", Map.of("email", "alice@example.com")));
    assertThat(resolver.fromAuthentication(withDefaultName)).hasValueSatisfying(
        s -> assertThat(s.id()).isEqualTo(SUBJECT_UUID));
  }

  @Test
  @DisplayName("SUB-03")
  void shouldForwardAuthorities() {
    var jwtAuth = new JwtAuthenticationToken(jwt(), List.of(new SimpleGrantedAuthority("kafka-admin")), "alice");
    var formAuth = UsernamePasswordAuthenticationToken.authenticated(
        "bob", "n/a", AuthorityUtils.createAuthorityList("g1", "g2"));

    AuthZenSubjectResolver resolver = resolverWithClaims("authorities", "email");

    assertThat(resolver.fromAuthentication(jwtAuth)).contains(new AuthZenModel.Subject(
        "user", "alice", Map.of("authorities", List.of("kafka-admin"), "email", "alice@example.com")));
    // SUB-05: email is not available on a username/password principal and is omitted
    assertThat(resolver.fromAuthentication(formAuth)).contains(
        new AuthZenModel.Subject("user", "bob", Map.of("authorities", List.of("g1", "g2"))));
  }

  @Test
  @DisplayName("SUB-03")
  void shouldOmitAuthoritiesWhenEmpty() {
    var auth = UsernamePasswordAuthenticationToken.authenticated("bob", "n/a", List.of());

    assertThat(resolverWithClaims("authorities").fromAuthentication(auth))
        .contains(new AuthZenModel.Subject("user", "bob", Map.of()));
  }

  @Test
  @DisplayName("SUB-03")
  void shouldNotForwardAuthoritiesUnlessConfigured() {
    var auth = UsernamePasswordAuthenticationToken.authenticated(
        "bob", "n/a", AuthorityUtils.createAuthorityList("g1"));

    assertThat(resolverWithClaims("email").fromAuthentication(auth))
        .contains(new AuthZenModel.Subject("user", "bob", Map.of()));
  }

  @Test
  @DisplayName("SUB-04")
  void shouldResolveOpaqueTokenAndEmptyWithoutSub() {
    var withSub = opaqueAuthentication(Map.of("sub", "u1", "email", "u1@example.com"));
    var withoutSub = opaqueAuthentication(Map.of("scope", "read"));

    AuthZenSubjectResolver resolver = resolverWithClaims("email");

    assertThat(resolver.fromAuthentication(withSub)).contains(
        new AuthZenModel.Subject("user", "u1", Map.of("email", "u1@example.com")));
    assertThat(withoutSub.getName()).isNullOrEmpty();
    assertThat(resolver.fromAuthentication(withoutSub)).isEmpty();
  }

  @Test
  @DisplayName("SUB-06")
  void shouldBeEmptyForAnonymous() {
    var anonymous = new AnonymousAuthenticationToken(
        "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    var notAuthenticated = UsernamePasswordAuthenticationToken.unauthenticated("alice", "secret");

    AuthZenSubjectResolver resolver = resolverWithClaims("authorities");

    assertThat(resolver.fromAuthentication(null)).isEmpty();
    assertThat(resolver.fromAuthentication(anonymous)).isEmpty();
    assertThat(notAuthenticated.isAuthenticated()).isFalse();
    assertThat(resolver.fromAuthentication(notAuthenticated)).isEmpty();
  }

  @Test
  @DisplayName("SUB-06")
  void shouldBeEmptyForBlankName() {
    var blankName = UsernamePasswordAuthenticationToken.authenticated("  ", "n/a", List.of());

    assertThat(resolverWithClaims().fromAuthentication(blankName)).isEmpty();
  }

  @Test
  @DisplayName("SUB-07")
  void shouldOmitNullClaims() {
    Map<String, Object> attributes = new LinkedHashMap<>();
    attributes.put("preferred_username", "alice");
    attributes.put("middle_name", null);
    attributes.put("groups", List.of("a", "b"));
    attributes.put("address", Map.of("city", "Hanoi"));
    var user = new DefaultOAuth2User(AuthorityUtils.createAuthorityList("ROLE_USER"), attributes, "preferred_username");
    var auth = new OAuth2AuthenticationToken(user, user.getAuthorities(), "keycloak");

    Optional<AuthZenModel.Subject> subject =
        resolverWithClaims("middle_name", "groups", "address", "missing").fromAuthentication(auth);

    assertThat(subject).hasValueSatisfying(s -> assertThat(s.properties())
        .containsOnlyKeys("groups", "address")
        .containsEntry("groups", List.of("a", "b"))
        .containsEntry("address", Map.of("city", "Hanoi")));
  }

  @Test
  void shouldIgnoreClaimsOfUnsupportedPrincipals() {
    var auth = UsernamePasswordAuthenticationToken.authenticated("bob", "n/a", List.of());

    assertThat(resolverWithClaims("email", "sub").fromAuthentication(auth))
        .contains(new AuthZenModel.Subject("user", "bob", Map.of()));
  }

  @Test
  void shouldResolveFromReactiveSecurityContext() {
    Authentication auth = oidcAuthentication();

    StepVerifier.create(resolverWithClaims("email").resolve()
            .contextWrite(ReactiveSecurityContextHolder.withAuthentication(auth)))
        .expectNext(new AuthZenModel.Subject("user", "alice", Map.of("email", "alice@example.com")))
        .verifyComplete();
  }

  @Test
  void shouldBeEmptyWithoutSecurityContext() {
    StepVerifier.create(resolverWithClaims("email").resolve())
        .verifyComplete();
  }

  @Test
  void shouldBeEmptyWhenSecurityContextHasNoAuthentication() {
    StepVerifier.create(resolverWithClaims().resolve()
            .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(
                Mono.just(new SecurityContextImpl()))))
        .verifyComplete();
  }

  @Test
  void shouldBeEmptyForAnonymousInReactiveSecurityContext() {
    Authentication anonymous = new AnonymousAuthenticationToken(
        "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

    StepVerifier.create(resolverWithClaims().resolve()
            .contextWrite(ReactiveSecurityContextHolder.withAuthentication(anonymous)))
        .verifyComplete();
  }

  @Test
  @DisplayName("SUB-03: Spring Security authentication factors are not forwarded as authorities")
  void shouldExcludeAuthenticationFactorAuthorities() {
    var jwtAuth = new JwtAuthenticationToken(jwt(), List.of(
        new SimpleGrantedAuthority("kafka-admin"),
        FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.BEARER_AUTHORITY)), "alice");
    var onlyFactor = new JwtAuthenticationToken(jwt(), List.of(
        FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.BEARER_AUTHORITY)), "alice");

    AuthZenSubjectResolver resolver = resolverWithClaims("authorities");

    assertThat(resolver.fromAuthentication(jwtAuth)).contains(
        new AuthZenModel.Subject("user", "alice", Map.of("authorities", List.of("kafka-admin"))));
    assertThat(resolver.fromAuthentication(onlyFactor)).contains(
        new AuthZenModel.Subject("user", "alice", Map.of()));
  }
}
