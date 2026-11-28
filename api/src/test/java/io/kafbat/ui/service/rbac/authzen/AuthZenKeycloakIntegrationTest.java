package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.kafbat.ui.AbstractIntegrationTest;
import io.kafbat.ui.container.KeycloakContainer;
import io.kafbat.ui.model.ActionDTO;
import io.kafbat.ui.model.PermissionCheckDTO;
import io.kafbat.ui.model.PermissionEvaluationRequestDTO;
import io.kafbat.ui.model.PermissionEvaluationResponseDTO;
import io.kafbat.ui.model.ResourceTypeDTO;
import io.kafbat.ui.model.TopicCreationDTO;
import io.kafbat.ui.service.ClustersStorage;
import io.kafbat.ui.service.StatisticsService;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.apache.kafka.clients.admin.NewTopic;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterAll;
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
 * End to end with real services: a user JWT issued by Keycloak → Kafbat UI as OAuth2 resource server → every decision
 * from Keycloak's AuthZEN endpoint (realm {@code src/test/resources/keycloak/kafbat-realm.json}, spec §8 E2E-01..06).
 */
@TestPropertySource(properties = {
    "auth.type=OAUTH2",
    "auth.oauth2.resource-server.jwt.principal-claim-name=preferred_username",
    "rbac.authzen.enabled=true",
    "rbac.authzen.resource-id-template={type}:{cluster}",
    "rbac.authzen.timeout=10s",
    "rbac.authzen.oauth2.client-id=" + KeycloakContainer.PEP_CLIENT_ID,
    "rbac.authzen.oauth2.client-secret=" + KeycloakContainer.PEP_CLIENT_SECRET
})
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class AuthZenKeycloakIntegrationTest extends AbstractIntegrationTest {

  private static final KeycloakContainer KEYCLOAK = new KeycloakContainer();
  private static final String PUBLIC_TOPIC = "public-authzen-a";
  private static final String PRIVATE_TOPIC = "private-authzen-b";
  private static final List<String> CREATED_TOPICS = new ArrayList<>();

  static {
    KEYCLOAK.start();
  }

  @Autowired
  private WebTestClient webTestClient;

  @Autowired
  private StatisticsService statisticsService;

  @Autowired
  private ClustersStorage clustersStorage;

  @DynamicPropertySource
  static void keycloak(DynamicPropertyRegistry registry) {
    registry.add("auth.oauth2.resource-server.jwt.jwk-set-uri", KEYCLOAK::jwksUri);
    registry.add("auth.oauth2.resource-server.jwt.issuer-uri", KEYCLOAK::issuerUri);
    registry.add("rbac.authzen.url", KEYCLOAK::authzenUrl);
    registry.add("rbac.authzen.oauth2.token-url", KEYCLOAK::tokenUrl);
  }

  @BeforeAll
  static void createTopics() {
    createTopic(new NewTopic(PUBLIC_TOPIC, 1, (short) 1));
    createTopic(new NewTopic(PRIVATE_TOPIC, 1, (short) 1));
    CREATED_TOPICS.addAll(List.of(PUBLIC_TOPIC, PRIVATE_TOPIC));
  }

  @AfterAll
  static void cleanUp() {
    CREATED_TOPICS.forEach(AbstractIntegrationTest::deleteTopic);
    KEYCLOAK.stop();
  }

  @Test
  @DisplayName("E2E-01: the cluster list follows the PDP")
  void shouldListOnlyPermittedClusters() {
    assertThat(clusterNames("alice")).containsExactlyInAnyOrder(LOCAL, SECOND_LOCAL);
    assertThat(clusterNames("bob")).containsExactly(LOCAL);
    assertThat(clusterNames("carol")).isEmpty();
  }

  @Test
  @DisplayName("E2E-02: topics are filtered by the regex policy on resource.properties.name")
  void shouldListOnlyPermittedTopics() {
    // topic lists come from the statistics snapshot: refresh it until the topics created above are in it
    var cluster = clustersStorage.getClusterByName(LOCAL).orElseThrow();
    Awaitility.await().atMost(Duration.ofSeconds(60)).until(() ->
        statisticsService.updateCache(cluster)
            .map(stats -> stats.getClusterState().getTopicStates().keySet()
                .containsAll(List.of(PUBLIC_TOPIC, PRIVATE_TOPIC)))
            .block());

    assertThat(topicNames("bob", "authzen")).containsExactly(PUBLIC_TOPIC);
    assertThat(topicNames("alice", "authzen")).contains(PUBLIC_TOPIC, PRIVATE_TOPIC);
  }

  @Test
  @DisplayName("E2E-03: creating a topic needs the create scope")
  void shouldAllowTopicCreationOnlyWhenPermitted() {
    String name = "authzen-created-" + UUID.randomUUID();

    createTopic("bob", name).expectStatus().isForbidden();
    createTopic("alice", name).expectStatus().isOk();
    CREATED_TOPICS.add(name);
  }

  @Test
  @DisplayName("E2E-04: cluster-scoped endpoints need cluster view")
  void shouldRequireClusterViewForBrokers() {
    get("carol", "/api/clusters/local/brokers").expectStatus().isForbidden();
    get("bob", "/api/clusters/local/brokers").expectStatus().isOk();
    get("bob", "/api/clusters/secondLocal/brokers").expectStatus().isForbidden();
  }

  @Test
  @DisplayName("E2E-05: the UI is told to evaluate permissions per check")
  void shouldTellTheUiToEvaluatePermissions() {
    get("bob", "/api/authorization")
        .expectStatus().isOk()
        .expectBody()
        .jsonPath("$.rbacEnabled").isEqualTo(true)
        .jsonPath("$.permissionMode").isEqualTo("EVALUATE")
        .jsonPath("$.userInfo.username").isEqualTo("bob");
  }

  @Test
  @DisplayName("KC-UI-01: the UI's permission checks are answered by Keycloak")
  void shouldEvaluateUiPermissionChecksWithKeycloak() {
    var request = new PermissionEvaluationRequestDTO().checks(List.of(
        uiCheck(ResourceTypeDTO.TOPIC, ActionDTO.VIEW, PUBLIC_TOPIC),
        uiCheck(ResourceTypeDTO.TOPIC, ActionDTO.VIEW, PRIVATE_TOPIC),
        uiCheck(ResourceTypeDTO.TOPIC, ActionDTO.CREATE, null),
        uiCheck(ResourceTypeDTO.TOPIC, ActionDTO.DELETE, PUBLIC_TOPIC)));

    PermissionEvaluationResponseDTO bob = evaluate("bob", request);
    PermissionEvaluationResponseDTO alice = evaluate("alice", request);

    assertThat(bob.getDecisions()).containsExactly(true, false, false, false);
    assertThat(alice.getDecisions()).containsExactly(true, true, true, true);
  }

  private PermissionEvaluationResponseDTO evaluate(String user, PermissionEvaluationRequestDTO request) {
    PermissionEvaluationResponseDTO response = webTestClient.post().uri("/api/authorization/evaluations")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + KEYCLOAK.userToken(user, user))
        .bodyValue(request)
        .exchange()
        .expectStatus().isOk()
        .expectBody(PermissionEvaluationResponseDTO.class)
        .returnResult()
        .getResponseBody();
    assertThat(response).isNotNull();
    return response;
  }

  private static PermissionCheckDTO uiCheck(ResourceTypeDTO resource, ActionDTO action, String value) {
    return new PermissionCheckDTO().clusterName(LOCAL).resource(resource).action(action).value(value);
  }

  @Test
  @DisplayName("E2E-06: requests without a token are rejected by the auth layer")
  void shouldRejectAnonymousRequests() {
    webTestClient.get().uri("/api/clusters").exchange().expectStatus().isUnauthorized();
  }

  private List<String> clusterNames(String user) {
    JsonNode clusters = get(user, "/api/clusters")
        .expectStatus().isOk()
        .expectBody(JsonNode.class)
        .returnResult()
        .getResponseBody();
    assertThat(clusters).isNotNull();
    List<String> names = new ArrayList<>();
    clusters.forEach(cluster -> names.add(cluster.get("name").asText()));
    return names;
  }

  private List<String> topicNames(String user, String search) {
    JsonNode page = get(user, "/api/clusters/local/topics?perPage=100&search=" + search)
        .expectStatus().isOk()
        .expectBody(JsonNode.class)
        .returnResult()
        .getResponseBody();
    assertThat(page).isNotNull();
    List<String> names = new ArrayList<>();
    page.get("topics").forEach(topic -> names.add(topic.get("name").asText()));
    return names;
  }

  private WebTestClient.ResponseSpec createTopic(String user, String name) {
    return webTestClient.post().uri("/api/clusters/local/topics")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + KEYCLOAK.userToken(user, user))
        .bodyValue(new TopicCreationDTO().name(name).partitions(1).replicationFactor(1))
        .exchange();
  }

  private WebTestClient.ResponseSpec get(String user, String uri) {
    return webTestClient.get().uri(uri)
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + KEYCLOAK.userToken(user, user))
        .exchange();
  }
}
