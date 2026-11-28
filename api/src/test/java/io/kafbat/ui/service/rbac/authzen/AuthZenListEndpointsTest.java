package io.kafbat.ui.service.rbac.authzen;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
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
import io.confluent.kafka.schemaregistry.avro.AvroSchema;
import io.confluent.kafka.schemaregistry.client.SchemaRegistryClient;
import io.kafbat.ui.AbstractIntegrationTest;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.apache.kafka.clients.admin.AdminClient;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * List endpoints in AuthZEN mode against a fake PDP with a fixed policy (spec §6, API-01..10): alice may do
 * everything, bob sees cluster {@code local} and resources named {@code public-*}, carol nothing. When the PDP fails,
 * lists answer 403 instead of an (empty or truncated) 200.
 */
@TestPropertySource(properties = {
    "auth.type=OAUTH2",
    "auth.oauth2.resource-server.jwt.issuer-uri=" + AuthZenListEndpointsTest.ISSUER,
    "auth.oauth2.resource-server.jwt.principal-claim-name=preferred_username",
    "rbac.authzen.enabled=true",
    "rbac.authzen.cache.enabled=false",
    "rbac.authzen.timeout=5s"
})
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class AuthZenListEndpointsTest extends AbstractIntegrationTest {

  static final String ISSUER = "https://idp.example.com";

  private static final String PUBLIC_TOPIC = "public-authzen-list-a";
  private static final String PRIVATE_TOPIC = "private-authzen-list-b";
  private static final String PUBLIC_GROUP = "public-authzen-group-1";
  private static final String PRIVATE_GROUP = "private-authzen-group-2";
  private static final String PUBLIC_SUBJECT = "public-authzen-subject-1";
  private static final String PRIVATE_SUBJECT = "private-authzen-subject-2";

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final AtomicBoolean PDP_DOWN = new AtomicBoolean();
  private static final RSAKey KEY = generateKey();
  private static final WireMockServer JWKS = startJwks();
  private static final MockWebServer PDP = startPdp();

  @Autowired
  private WebTestClient webTestClient;

  @DynamicPropertySource
  static void urls(DynamicPropertyRegistry registry) {
    registry.add("auth.oauth2.resource-server.jwt.jwk-set-uri", () -> JWKS.baseUrl() + "/jwks");
    registry.add("rbac.authzen.url", () -> PDP.url("/").toString());
  }

  @BeforeAll
  static void createData() throws Exception {
    createTopic(new NewTopic(PUBLIC_TOPIC, 1, (short) 1));
    createTopic(new NewTopic(PRIVATE_TOPIC, 1, (short) 1));
    try (AdminClient admin = adminClient()) {
      var offsets = Map.of(new TopicPartition(PUBLIC_TOPIC, 0), new OffsetAndMetadata(0));
      admin.alterConsumerGroupOffsets(PUBLIC_GROUP, offsets).all().get();
      admin.alterConsumerGroupOffsets(PRIVATE_GROUP, offsets).all().get();
    }
    SchemaRegistryClient registry = schemaRegistry.schemaRegistryClient();
    registry.register(PUBLIC_SUBJECT, new AvroSchema("\"string\""));
    registry.register(PRIVATE_SUBJECT, new AvroSchema("\"string\""));
  }

  @AfterAll
  static void cleanUp() throws Exception {
    try (AdminClient admin = adminClient()) {
      admin.deleteConsumerGroups(List.of(PUBLIC_GROUP, PRIVATE_GROUP)).all().get();
    }
    deleteTopic(PUBLIC_TOPIC);
    deleteTopic(PRIVATE_TOPIC);
    SchemaRegistryClient registry = schemaRegistry.schemaRegistryClient();
    registry.deleteSubject(PUBLIC_SUBJECT);
    registry.deleteSubject(PRIVATE_SUBJECT);
    JWKS.stop();
    PDP.shutdown();
  }

  @AfterEach
  void pdpBackUp() {
    PDP_DOWN.set(false);
  }

  @Test
  @DisplayName("API-08: schemas are filtered before search and pagination")
  void shouldFilterSchemas() {
    assertThat(names("bob", "/api/clusters/local/schemas?perPage=100&search=authzen-subject", "schemas", "subject"))
        .containsExactly(PUBLIC_SUBJECT);
    assertThat(names("alice", "/api/clusters/local/schemas?perPage=100&search=authzen-subject", "schemas", "subject"))
        .containsExactlyInAnyOrder(PUBLIC_SUBJECT, PRIVATE_SUBJECT);
    assertThat(names("carol", "/api/clusters/local/schemas?perPage=100&search=authzen-subject", "schemas", "subject"))
        .isEmpty();
  }

  @Test
  @DisplayName("API-05: the consumer group page only counts permitted groups")
  void shouldFilterConsumerGroups() {
    String uri = "/api/clusters/local/consumer-groups/paged?perPage=100&search=authzen-group";

    assertThat(names("bob", uri, "consumerGroups", "groupId")).containsExactly(PUBLIC_GROUP);
    assertThat(names("alice", uri, "consumerGroups", "groupId"))
        .containsExactlyInAnyOrder(PUBLIC_GROUP, PRIVATE_GROUP);
  }

  @Test
  @DisplayName("API-07: groups of a topic are filtered by consumer view")
  void shouldFilterTopicConsumerGroups() {
    JsonNode groups = getJson("bob", "/api/clusters/local/topics/" + PUBLIC_TOPIC + "/consumer-groups");

    List<String> ids = new ArrayList<>();
    groups.forEach(group -> ids.add(group.get("groupId").asText()));
    assertThat(ids).containsExactly(PUBLIC_GROUP);
  }

  @Test
  @DisplayName("API-09: connects are filtered by connect view")
  void shouldFilterConnects() {
    assertThat(names("alice", "/api/clusters/local/connects", null, "name"))
        .containsExactlyInAnyOrder("kafka-connect", "notavailable");
    assertThat(names("bob", "/api/clusters/local/connects", null, "name")).isEmpty();
  }

  @Test
  @DisplayName("API-01/09/02/08: a failing PDP turns list endpoints into 403, never into a partial 200")
  void shouldAnswer403InsteadOfPartialListsWhenPdpFails() {
    PDP_DOWN.set(true);

    getAs("alice", "/api/clusters").expectStatus().isForbidden();
    getAs("alice", "/api/clusters/local/connects").expectStatus().isForbidden();
    getAs("alice", "/api/clusters/local/topics?perPage=100").expectStatus().isForbidden();
    getAs("alice", "/api/clusters/local/schemas?perPage=100").expectStatus().isForbidden();
  }

  private List<String> names(String user, String uri, String arrayField, String nameField) {
    JsonNode body = getJson(user, uri);
    JsonNode items = arrayField == null ? body : body.get(arrayField);
    List<String> names = new ArrayList<>();
    if (items != null) {
      items.forEach(item -> names.add(item.get(nameField).asText()));
    }
    return names;
  }

  private JsonNode getJson(String user, String uri) {
    JsonNode body = getAs(user, uri)
        .expectStatus().isOk()
        .expectBody(JsonNode.class)
        .returnResult()
        .getResponseBody();
    assertThat(body).isNotNull();
    return body;
  }

  private WebTestClient.ResponseSpec getAs(String user, String uri) {
    return webTestClient.get().uri(uri)
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token(user))
        .exchange();
  }

  /**
   * alice: everything; bob: cluster local and anything named public-* (view only); others: nothing.
   */
  private static boolean permits(String user, JsonNode resource, String action) {
    return switch (user) {
      case "alice" -> true;
      case "bob" -> "cluster".equals(resource.path("type").asText())
          ? "local".equals(resource.path("properties").path("cluster").asText())
          : "view".equals(action) && resource.path("properties").path("name").asText().startsWith("public-");
      default -> false;
    };
  }

  private static MockResponse answer(RecordedRequest request) throws IOException {
    if (PDP_DOWN.get()) {
      return new MockResponse().setResponseCode(503);
    }
    JsonNode body = MAPPER.readTree(request.getBody().readUtf8());
    String user = body.path("subject").path("id").asText();
    ObjectNode response = MAPPER.createObjectNode();
    if (request.getPath() != null && request.getPath().endsWith("/evaluations")) {
      ArrayNode evaluations = response.putArray("evaluations");
      body.path("evaluations").forEach(item -> evaluations.addObject()
          .put("decision", permits(user, item.path("resource"), item.path("action").path("name").asText())));
    } else {
      response.put("decision", permits(user, body.path("resource"), body.path("action").path("name").asText()));
    }
    return new MockResponse().setHeader("Content-Type", "application/json").setBody(response.toString());
  }

  private static MockWebServer startPdp() {
    var server = new MockWebServer();
    server.setDispatcher(new Dispatcher() {
      @NotNull
      @Override
      public MockResponse dispatch(@NotNull RecordedRequest request) {
        try {
          return answer(request);
        } catch (IOException e) {
          return new MockResponse().setResponseCode(400);
        }
      }
    });
    try {
      server.start();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
    return server;
  }

  private static AdminClient adminClient() {
    Properties props = new Properties();
    props.put(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.getBootstrapServers());
    return AdminClient.create(props);
  }

  private static String token(String user) {
    var claims = new JWTClaimsSet.Builder()
        .issuer(ISSUER)
        .subject(user + "-id")
        .claim("preferred_username", user)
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
      return new RSAKeyGenerator(2048).keyID("authzen-list-test").generate();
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
}
