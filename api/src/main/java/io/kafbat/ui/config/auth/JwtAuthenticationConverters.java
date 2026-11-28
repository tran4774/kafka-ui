package io.kafbat.ui.config.auth;

import org.springframework.boot.context.properties.PropertyMapper;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerProperties;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.util.StringUtils;

/**
 * Builds the JWT to authentication conversion configured by {@code auth.oauth2.resource-server.jwt.*}: principal
 * claim name, authorities claim name, authority prefix and authorities claim delimiter.
 */
public final class JwtAuthenticationConverters {

  private JwtAuthenticationConverters() {
  }

  public static JwtAuthenticationConverter fromProperties(OAuth2ResourceServerProperties.Jwt jwt) {
    var authoritiesConverter = new JwtGrantedAuthoritiesConverter();
    var map = PropertyMapper.get();
    map.from(jwt.getAuthorityPrefix()).to(authoritiesConverter::setAuthorityPrefix);
    map.from(jwt.getAuthoritiesClaimDelimiter()).when(StringUtils::hasLength)
        .to(authoritiesConverter::setAuthoritiesClaimDelimiter);
    map.from(jwt.getAuthoritiesClaimName()).whenHasText().to(authoritiesConverter::setAuthoritiesClaimName);

    var converter = new JwtAuthenticationConverter();
    map.from(jwt.getPrincipalClaimName()).whenHasText().to(converter::setPrincipalClaimName);
    converter.setJwtGrantedAuthoritiesConverter(authoritiesConverter);
    return converter;
  }
}
