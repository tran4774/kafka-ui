package io.kafbat.ui.config.auth;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import io.kafbat.ui.model.ApplicationConfigDTO;
import io.kafbat.ui.model.ApplicationConfigPropertiesDTO;
import io.kafbat.ui.service.rbac.AccessControlService;
import java.io.IOException;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * Whole chain without Kafka: a JWT bearer request reaches the resource server, the AuthZEN subject is built from the
 * configured principal/authorities claims, and the decision of a (fake) PDP is enforced. YAML roles are configured on
 * purpose and must have no effect.
 */
@SpringBootTest
@AutoConfigureWebTestClient
@TestPropertySource(properties = {
    "auth.type=OAUTH2",
    "dynamic.config.enabled=true",
    "auth.oauth2.resource-server.jwt.issuer-uri=" + OAuthResourceServerAuthZenTest.ISSUER,
    "auth.oauth2.resource-server.jwt.principal-claim-name=preferred_username",
    "auth.oauth2.resource-server.jwt.authorities-claim-name=roles",
    "auth.oauth2.resource-server.jwt.authority-prefix=",
    "rbac.authzen.enabled=true",
    "rbac.authzen.cache.enabled=false",
    "rbac.authzen.timeout=10s",
    "rbac.authzen.subject.claims[0]=authorities",
    "rbac.authzen.subject.claims[1]=email",
    "rbac.roles[0].name=ignored-admins",
    "rbac.roles[0].clusters[0]=local",
    "rbac.roles[0].subjects[0].provider=oauth",
    "rbac.roles[0].subjects[0].type=role",
    "rbac.roles[0].subjects[0].value=kafka-admin",
    "rbac.roles[0].permissions[0].resource=applicationconfig",
    "rbac.roles[0].permissions[0].actions[0]=all"
})
class OAuthResourceServerAuthZenTest {

  static final String ISSUER = "https://idp.example.com";

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final RSAKey KEY = generateKey();
  private static final WireMockServer JWKS = startJwks();
  private static final AtomicReference<MockResponse> PDP_ANSWER = new AtomicReference<>();
  private static final BlockingQueue<RecordedRequest> PDP_REQUESTS = new LinkedBlockingQueue<>();
  private static final MockWebServer PDP = startPdp();

  @Autowired
  private WebTestClient webTestClient;

  @Autowired
  private AccessControlService accessControlService;

  @DynamicPropertySource
  static void urls(DynamicPropertyRegistry registry) {
    registry.add("auth.oauth2.resource-server.jwt.jwk-set-uri", () -> JWKS.baseUrl() + "/jwks");
    registry.add("rbac.authzen.url", () -> PDP.url("/pdp").toString());
  }

  @AfterAll
  static void stopServers() throws IOException {
    JWKS.stop();
    PDP.shutdown();
  }

  @BeforeEach
  void resetPdp() {
    PDP_REQUESTS.clear();
    PDP_ANSWER.set(decision(true));
  }

  @Test
  void shouldIgnoreYamlRolesAndTellTheUiToEvaluatePermissions() {
    assertThat(accessControlService.isAuthZenEnabled()).isTrue();
    assertThat(accessControlService.isRbacEnabled()).isFalse();
    assertThat(accessControlService.getRoles()).isEmpty();

    webTestClient.get().uri("/api/authorization")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token())
        .exchange()
        .expectStatus().isOk()
        .expectBody()
        .jsonPath("$.rbacEnabled").isEqualTo(true)
        .jsonPath("$.permissionMode").isEqualTo("EVALUATE")
        .jsonPath("$.userInfo.username").isEqualTo("alice")
        .jsonPath("$.userInfo.permissions").isEmpty();
  }

  @Test
  void shouldUsePrincipalClaimNameAsSubjectIdAndForwardClaims() throws InterruptedException {
    validateConfig(token()).expectStatus().isOk();

    JsonNode request = nextPdpRequest("/pdp/access/v1/evaluation");
    assertThat(request.at("/subject/type").asText()).isEqualTo("user");
    assertThat(request.at("/subject/id").asText()).isEqualTo("alice");
    assertThat(request.at("/subject/properties/authorities").toString()).isEqualTo("[\"kafka-admin\"]");
    assertThat(request.at("/subject/properties/email").asText()).isEqualTo("alice@example.com");
    assertThat(request.at("/resource/type").asText()).isEqualTo("applicationconfig");
    assertThat(request.at("/resource/id").asText()).isEqualTo("applicationconfig");
    assertThat(request.at("/action/name").asText()).isEqualTo("edit");
  }

  @Test
  void shouldReturn403WhenPdpDenies() {
    PDP_ANSWER.set(decision(false));

    validateConfig(token()).expectStatus().isForbidden();
  }

  @Test
  void shouldReturn403WhenPdpIsDown() {
    PDP_ANSWER.set(new MockResponse().setResponseCode(500));

    validateConfig(token()).expectStatus().isForbidden();
  }

  @Test
  void shouldReturn403WhenPdpAnswersWithNonBooleanDecision() {
    PDP_ANSWER.set(new MockResponse()
        .setHeader("Content-Type", "application/json")
        .setBody("{\"decision\":\"true\"}"));

    validateConfig(token()).expectStatus().isForbidden();
  }

  @Test
  void shouldRejectRequestsWithoutTokenBeforeAskingThePdp() {
    webTestClient.put().uri("/api/config/validated")
        .bodyValue(new ApplicationConfigDTO().properties(new ApplicationConfigPropertiesDTO()))
        .exchange()
        .expectStatus().isUnauthorized();

    assertThat(PDP_REQUESTS).isEmpty();
  }

  private WebTestClient.ResponseSpec validateConfig(String token) {
    return webTestClient.put().uri("/api/config/validated")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
        .bodyValue(new ApplicationConfigDTO().properties(new ApplicationConfigPropertiesDTO()))
        .exchange();
  }

  private static JsonNode nextPdpRequest(String expectedPath) throws InterruptedException {
    RecordedRequest request = PDP_REQUESTS.poll(5, TimeUnit.SECONDS);
    assertThat(request).as("PDP request").isNotNull();
    assertThat(request.getPath()).isEqualTo(expectedPath);
    assertThat(request.getHeader("X-Request-ID")).isNotBlank();
    try {
      return MAPPER.readTree(request.getBody().readUtf8());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private static MockResponse decision(boolean decision) {
    return new MockResponse()
        .setHeader("Content-Type", "application/json")
        .setBody("{\"decision\":" + decision + "}");
  }

  private static String token() {
    var claims = new JWTClaimsSet.Builder()
        .issuer(ISSUER)
        .subject("3f1c2b4e-1111-4222-8333-944455556666")
        .claim("preferred_username", "alice")
        .claim("email", "alice@example.com")
        .claim("roles", List.of("kafka-admin"))
        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
        .build();
    try {
      var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY.getKeyID()).build(), claims);
      jwt.sign(new RSASSASigner(KEY));
      return jwt.serialize();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  private static RSAKey generateKey() {
    try {
      return new RSAKeyGenerator(2048).keyID("authzen-test").generate();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  private static WireMockServer startJwks() {
    var server = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
    server.start();
    server.stubFor(get("/jwks").willReturn(aResponse()
        .withHeader("Content-Type", "application/json")
        .withBody(new JWKSet(KEY.toPublicJWK()).toString())));
    return server;
  }

  private static MockWebServer startPdp() {
    var server = new MockWebServer();
    server.setDispatcher(new Dispatcher() {
      @NotNull
      @Override
      public MockResponse dispatch(@NotNull RecordedRequest request) {
        PDP_REQUESTS.add(request);
        return PDP_ANSWER.get();
      }
    });
    try {
      server.start();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
    return server;
  }
}
