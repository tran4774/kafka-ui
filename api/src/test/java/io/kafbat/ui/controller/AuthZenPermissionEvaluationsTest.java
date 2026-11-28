package io.kafbat.ui.controller;

import static org.assertj.core.api.Assertions.assertThat;

import io.kafbat.ui.config.auth.JwtTestSupport;
import io.kafbat.ui.model.ActionDTO;
import io.kafbat.ui.model.PermissionCheckDTO;
import io.kafbat.ui.model.PermissionEvaluationRequestDTO;
import io.kafbat.ui.model.PermissionEvaluationResponseDTO;
import io.kafbat.ui.model.ResourceTypeDTO;
import io.kafbat.ui.service.rbac.authzen.FakeAuthZenPdp;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * {@code POST /api/authorization/evaluations} in AuthZEN mode against a fake PDP (UI spec §1–2). The cluster
 * {@code local} is configured but never reached: no check needs Kafka.
 */
@SpringBootTest
@AutoConfigureWebTestClient
@TestPropertySource(properties = {
    "auth.type=OAUTH2",
    "auth.oauth2.resource-server.jwt.issuer-uri=" + JwtTestSupport.ISSUER,
    "auth.oauth2.resource-server.jwt.principal-claim-name=preferred_username",
    "kafka.clusters.0.name=local",
    "kafka.clusters.0.bootstrapServers=localhost:9",
    "rbac.authzen.enabled=true",
    "rbac.authzen.cache.enabled=false",
    "rbac.authzen.timeout=10s"
})
class AuthZenPermissionEvaluationsTest {

  private static final JwtTestSupport IDP = new JwtTestSupport();
  private static final FakeAuthZenPdp PDP = new FakeAuthZenPdp();

  @Autowired
  private WebTestClient webTestClient;

  @DynamicPropertySource
  static void urls(DynamicPropertyRegistry registry) {
    registry.add("auth.oauth2.resource-server.jwt.jwk-set-uri", IDP::jwksUri);
    registry.add("rbac.authzen.url", PDP::url);
  }

  @AfterAll
  static void stop() throws IOException {
    IDP.close();
    PDP.close();
  }

  @BeforeEach
  void resetPdp() {
    PDP.reset();
    // cluster and application config are allowed; named resources only when named public-*; type-wide checks too
    PDP.policy((subject, evaluation) -> {
      String type = evaluation.at("/resource/type").asText();
      String name = evaluation.at("/resource/properties/name").asText("");
      return "cluster".equals(type) || "applicationconfig".equals(type) || name.isEmpty()
          || name.startsWith("public-");
    });
  }

  @Test
  @DisplayName("AUI-01: the UI is told to evaluate permissions per check")
  void shouldReportEvaluateMode() {
    webTestClient.get().uri("/api/authorization")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + IDP.token("alice", List.of()))
        .exchange()
        .expectStatus().isOk()
        .expectBody()
        .jsonPath("$.rbacEnabled").isEqualTo(true)
        .jsonPath("$.permissionMode").isEqualTo("EVALUATE")
        .jsonPath("$.userInfo.username").isEqualTo("alice")
        .jsonPath("$.userInfo.permissions").isEmpty();
  }

  @Test
  @DisplayName("EV-01/06/11: decisions follow the request order; invalid checks are denied without a PDP call")
  void shouldAnswerInRequestOrderAndDenyInvalidChecks() {
    List<Boolean> decisions = evaluate(
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a"),
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "private-b"),
        check("local", ResourceTypeDTO.APPLICATIONCONFIG, ActionDTO.EDIT, null),
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.EXECUTE, "public-a"),
        check("unknown", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a"),
        check("local", ResourceTypeDTO.CONNECTOR, ActionDTO.VIEW, "no-slash"));

    assertThat(decisions).containsExactly(true, false, true, false, false, false);
    assertThat(PDP.evaluations()).extracting(e -> e.at("/resource/type").asText() + "|"
            + e.at("/resource/id").asText() + "|" + e.at("/action/name").asText())
        .containsExactlyInAnyOrder(
            "cluster|local|view",
            "topic|local/public-a|view",
            "topic|local/private-b|view",
            "applicationconfig|applicationconfig|edit");
  }

  @Test
  @DisplayName("EV-07: identical checks get the same decision and are asked once")
  void shouldAskThePdpOnceForIdenticalChecks() {
    List<Boolean> decisions = evaluate(
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a"),
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a"));

    assertThat(decisions).containsExactly(true, true);
    assertThat(PDP.evaluations()).hasSize(2); // cluster view + the topic check
  }

  @Test
  @DisplayName("EV-02: no checks, no PDP call")
  void shouldAnswerEmptyRequestWithoutPdp() {
    assertThat(evaluate()).isEmpty();
    assertThat(PDP.calls()).isEmpty();
  }

  @Test
  @DisplayName("EV-03/EV-15: more than 200 checks is a bad request")
  void shouldRejectTooManyChecks() {
    var check = check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a");

    post(new PermissionEvaluationRequestDTO().checks(Collections.nCopies(201, check)), IDP.token("alice", List.of()))
        .expectStatus().isBadRequest();
    assertThat(evaluate(Collections.nCopies(200, check).toArray(PermissionCheckDTO[]::new)))
        .hasSize(200)
        .containsOnly(true);
  }

  @Test
  @DisplayName("EV-16: a value longer than 512 characters is denied without a PDP call")
  void shouldDenyOverlongValueWithoutPdp() {
    String overlong = "public-" + "x".repeat(506);

    List<Boolean> decisions = evaluate(
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, overlong),
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a"));

    assertThat(overlong).hasSize(513);
    assertThat(decisions).containsExactly(false, true);
    assertThat(PDP.evaluations()).extracting(e -> e.at("/resource/id").asText())
        .containsExactlyInAnyOrder("local", "local/public-a");
  }

  @Test
  @DisplayName("EV-04: evaluating permissions requires authentication")
  void shouldRequireAuthentication() {
    webTestClient.post().uri("/api/authorization/evaluations")
        .bodyValue(new PermissionEvaluationRequestDTO().checks(List.of()))
        .exchange()
        .expectStatus().isUnauthorized();
  }

  @Test
  @DisplayName("EV-05: a failing PDP fails the whole evaluation with 403")
  void shouldAnswer403WhenPdpFails() {
    PDP.down(true);

    post(request(check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a")), IDP.token("alice", List.of()))
        .expectStatus().isForbidden();
  }

  @Test
  @DisplayName("EV-10: a global compatibility change is asked without a subject name")
  void shouldAskGlobalCompatibilityWithoutName() {
    evaluate(check("local", ResourceTypeDTO.SCHEMA, ActionDTO.MODIFY_GLOBAL_COMPATIBILITY, "some-subject"));

    assertThat(PDP.evaluations())
        .filteredOn(e -> "schema".equals(e.at("/resource/type").asText()))
        .singleElement()
        .satisfies(e -> {
          assertThat(e.at("/resource/properties/name").isMissingNode()).isTrue();
          assertThat(e.at("/action/name").asText()).isEqualTo("modify_global_compatibility");
        });
  }

  @Test
  @DisplayName("EV-14: RESTART of a connect is asked as operate")
  void shouldAskRestartAsOperate() {
    evaluate(check("local", ResourceTypeDTO.CONNECT, ActionDTO.RESTART, "public-connect"));

    assertThat(PDP.evaluations())
        .filteredOn(e -> "connect".equals(e.at("/resource/type").asText()))
        .singleElement()
        .satisfies(e -> assertThat(e.at("/action/name").asText()).isEqualTo("operate"));
  }

  @Test
  @DisplayName("EV-13: an unknown resource type is a bad request")
  void shouldRejectUnknownEnumValues() {
    webTestClient.post().uri("/api/authorization/evaluations")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + IDP.token("alice", List.of()))
        .contentType(MediaType.APPLICATION_JSON)
        .bodyValue("{\"checks\":[{\"clusterName\":\"local\",\"resource\":\"NOPE\",\"action\":\"VIEW\"}]}")
        .exchange()
        .expectStatus().isBadRequest();
  }

  private List<Boolean> evaluate(PermissionCheckDTO... checks) {
    PermissionEvaluationResponseDTO response = post(request(checks), IDP.token("alice", List.of()))
        .expectStatus().isOk()
        .expectBody(PermissionEvaluationResponseDTO.class)
        .returnResult()
        .getResponseBody();
    assertThat(response).isNotNull();
    return response.getDecisions();
  }

  private WebTestClient.ResponseSpec post(PermissionEvaluationRequestDTO request, String token) {
    return webTestClient.post().uri("/api/authorization/evaluations")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
        .bodyValue(request)
        .exchange();
  }

  private static PermissionEvaluationRequestDTO request(PermissionCheckDTO... checks) {
    return new PermissionEvaluationRequestDTO().checks(List.of(checks));
  }

  private static PermissionCheckDTO check(String cluster, ResourceTypeDTO resource, ActionDTO action, String value) {
    return new PermissionCheckDTO().clusterName(cluster).resource(resource).action(action).value(value);
  }
}
