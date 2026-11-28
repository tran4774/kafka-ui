package io.kafbat.ui.config.auth;

import io.kafbat.ui.service.rbac.AccessControlService;
import org.jspecify.annotations.NonNull;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerProperties;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Mono;

public class RbacReactiveJwtAuthenticationConverter
    implements Converter<Jwt, Mono<AbstractAuthenticationToken>> {

  private final AccessControlService accessControlService;
  private final JwtAuthenticationConverter delegate;

  public RbacReactiveJwtAuthenticationConverter(AccessControlService accessControlService,
                                                OAuth2ResourceServerProperties.Jwt jwt) {
    this.accessControlService = accessControlService;
    this.delegate = JwtAuthenticationConverters.fromProperties(jwt);
  }

  @Override
  public Mono<AbstractAuthenticationToken> convert(@NonNull Jwt jwt) {
    var token = delegate.convert(jwt);
    var username = StringUtils.hasText(token.getName()) ? token.getName() : null;
    return Mono.just(RbacBearerTokenAuthentication.of(
        accessControlService, jwt.getTokenValue(), username, jwt.getSubject(), token.getAuthorities()));
  }
}
