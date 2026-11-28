package io.kafbat.ui.controller;

import static org.assertj.core.api.Assertions.assertThat;

import io.kafbat.ui.config.auth.JwtTestSupport;
import io.kafbat.ui.model.ActionDTO;
import io.kafbat.ui.model.PermissionCheckDTO;
import io.kafbat.ui.model.PermissionEvaluationRequestDTO;
import io.kafbat.ui.model.PermissionEvaluationResponseDTO;
import io.kafbat.ui.model.ResourceTypeDTO;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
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
 * YAML RBAC keeps the permission list for the UI ({@code permissionMode=LIST}); the evaluation endpoint still answers
 * from the roles (UI spec AUI-02, EV-08).
 */
@SpringBootTest
@AutoConfigureWebTestClient
@TestPropertySource(properties = {
    "auth.type=OAUTH2",
    "auth.oauth2.resource-server.jwt.issuer-uri=" + JwtTestSupport.ISSUER,
    "auth.oauth2.resource-server.jwt.principal-claim-name=preferred_username",
    "auth.oauth2.resource-server.jwt.authorities-claim-name=roles",
    "auth.oauth2.resource-server.jwt.authority-prefix=",
    "kafka.clusters.0.name=local",
    "kafka.clusters.0.bootstrapServers=localhost:9",
    "rbac.roles[0].name=public-topic-viewers",
    "rbac.roles[0].clusters[0]=local",
    "rbac.roles[0].subjects[0].provider=oauth",
    "rbac.roles[0].subjects[0].type=role",
    "rbac.roles[0].subjects[0].value=kafka-viewer",
    "rbac.roles[0].permissions[0].resource=topic",
    "rbac.roles[0].permissions[0].value=public-.*",
    "rbac.roles[0].permissions[0].actions[0]=view"
})
class RbacPermissionEvaluationsTest {

  private static final JwtTestSupport IDP = new JwtTestSupport();

  @Autowired
  private WebTestClient webTestClient;

  @DynamicPropertySource
  static void urls(DynamicPropertyRegistry registry) {
    registry.add("auth.oauth2.resource-server.jwt.jwk-set-uri", IDP::jwksUri);
  }

  @AfterAll
  static void stop() {
    IDP.close();
  }

  @Test
  @DisplayName("AUI-02: YAML RBAC hands the permission list to the UI")
  void shouldReportListModeWithPermissions() {
    webTestClient.get().uri("/api/authorization")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + IDP.token("bob", List.of("kafka-viewer")))
        .exchange()
        .expectStatus().isOk()
        .expectBody()
        .jsonPath("$.rbacEnabled").isEqualTo(true)
        .jsonPath("$.permissionMode").isEqualTo("LIST")
        .jsonPath("$.userInfo.permissions[0].resource").isEqualTo("TOPIC")
        .jsonPath("$.userInfo.permissions[0].value").isEqualTo("public-.*");
  }

  @Test
  @DisplayName("EV-08: evaluations follow the YAML roles")
  void shouldEvaluateAgainstYamlRoles() {
    PermissionEvaluationResponseDTO response = webTestClient.post().uri("/api/authorization/evaluations")
        .header(HttpHeaders.AUTHORIZATION, "Bearer " + IDP.token("bob", List.of("kafka-viewer")))
        .bodyValue(new PermissionEvaluationRequestDTO().checks(List.of(
            check(ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "public-a"),
            check(ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "private-b"),
            check(ResourceTypeDTO.TOPIC, ActionDTO.DELETE, "public-a"))))
        .exchange()
        .expectStatus().isOk()
        .expectBody(PermissionEvaluationResponseDTO.class)
        .returnResult()
        .getResponseBody();

    assertThat(response).isNotNull();
    assertThat(response.getDecisions()).containsExactly(true, false, false);
  }

  private static PermissionCheckDTO check(ResourceTypeDTO resource, ActionDTO action, String value) {
    return new PermissionCheckDTO().clusterName("local").resource(resource).action(action).value(value);
  }
}
