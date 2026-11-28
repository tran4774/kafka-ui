package io.kafbat.ui.config.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.Date;
import java.util.List;

/**
 * A test identity provider: an RS256 key whose public part is served as JWKS by WireMock, and signed access tokens
 * ({@code preferred_username} + {@code roles} claims) for a resource-server configured with {@link #ISSUER}.
 */
public final class JwtTestSupport implements AutoCloseable {

  public static final String ISSUER = "https://idp.example.com";

  private final RSAKey key;
  private final WireMockServer jwks;

  public JwtTestSupport() {
    try {
      this.key = new RSAKeyGenerator(2048).keyID("test-" + System.nanoTime()).generate();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
    this.jwks = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
    jwks.start();
    jwks.stubFor(get("/jwks").willReturn(aResponse()
        .withHeader("Content-Type", "application/json")
        .withBody(new JWKSet(key.toPublicJWK()).toString())));
  }

  public String jwksUri() {
    return jwks.baseUrl() + "/jwks";
  }

  public String token(String username, List<String> roles) {
    var claims = new JWTClaimsSet.Builder()
        .issuer(ISSUER)
        .subject(username + "-id")
        .claim("preferred_username", username)
        .claim("roles", roles)
        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
        .build();
    try {
      var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), claims);
      jwt.sign(new RSASSASigner(key));
      return jwt.serialize();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public void close() {
    jwks.stop();
  }
}
