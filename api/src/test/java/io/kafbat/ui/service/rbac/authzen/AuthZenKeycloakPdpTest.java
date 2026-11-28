package io.kafbat.ui.service.rbac.authzen;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.kafbat.ui.config.ClustersProperties;
import io.kafbat.ui.container.KeycloakContainer;
import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.permission.TopicAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import reactor.test.StepVerifier;

/**
 * The AuthZEN client and evaluator against a real Keycloak PDP (spec §8, KC-01..04).
 */
@Testcontainers
class AuthZenKeycloakPdpTest {

  @Container
  static final KeycloakContainer KEYCLOAK = new KeycloakContainer();

  private static AuthZenClient client;

  @BeforeAll
  static void createClient() {
    client = new AuthZenClient(properties(KeycloakContainer.PEP_CLIENT_SECRET));
  }

  static Stream<Arguments> decisionMatrix() {
    return Stream.of(
        Arguments.of("alice", "cluster", "cluster:local", null, "view", true),
        Arguments.of("alice", "cluster", "cluster:secondLocal", null, "view", true),
        Arguments.of("alice", "topic", "topic:local", "private-x", "create", true),
        Arguments.of("bob", "cluster", "cluster:local", null, "view", true),
        Arguments.of("bob", "cluster", "cluster:secondLocal", null, "view", false),
        Arguments.of("bob", "topic", "topic:local", "public-a", "view", true),
        Arguments.of("bob", "topic", "topic:local", "private-b", "view", false),
        Arguments.of("bob", "topic", "topic:local", "public-a", "create", false),
        Arguments.of("bob", "applicationconfig", "applicationconfig", null, "view", true),
        Arguments.of("bob", "applicationconfig", "applicationconfig", null, "edit", false),
        Arguments.of("carol", "cluster", "cluster:local", null, "view", false),
        Arguments.of("alice", "topic", "topic:unknown", "x", "view", false),
        Arguments.of("alice", "consumer", "topic:local", "g", "view", false)
    );
  }

  @ParameterizedTest(name = "{0} {4} {1} {2} name={3} -> {5}")
  @MethodSource("decisionMatrix")
  @DisplayName("KC-01/KC-02: single evaluation matches the decision matrix")
  void shouldMatchDecisionMatrix(String user, String type, String id, String name, String action, boolean expected) {
    StepVerifier.create(client.evaluate(subject(user), List.of(check(type, id, name, action))))
        .expectNext(List.of(expected))
        .verifyComplete();
  }

  @Test
  @DisplayName("KC-01: batch evaluation keeps the request order")
  void shouldReturnBatchDecisionsInRequestOrder() {
    List<Check> checks = List.of(
        check("cluster", "cluster:local", null, "view"),
        check("cluster", "cluster:secondLocal", null, "view"),
        check("topic", "topic:local", "public-a", "view"),
        check("topic", "topic:local", "private-b", "view"),
        check("topic", "topic:local", "public-a", "create"),
        check("applicationconfig", "applicationconfig", null, "view"),
        check("applicationconfig", "applicationconfig", null, "edit"));

    StepVerifier.create(client.evaluate(subject("bob"), checks))
        .expectNext(List.of(true, false, true, false, false, true, false))
        .verifyComplete();
  }

  @Test
  @DisplayName("KC-04: the user id (JWT sub) works as subject id like the username")
  void shouldAcceptUserIdAsSubject() throws Exception {
    String sub = claim(KEYCLOAK.userToken("bob", "bob"), "sub");

    StepVerifier.create(client.evaluate(
            new AuthZenModel.Subject("user", sub, Map.of()),
            List.of(check("topic", "topic:local", "public-a", "view"), check("topic", "topic:local", "x", "view"))))
        .expectNext(List.of(true, false))
        .verifyComplete();
  }

  @Test
  @DisplayName("KC-03: a wrong client secret is a PDP failure, never a decision")
  void shouldFailWithWrongClientSecret() {
    var wrongSecretClient = new AuthZenClient(properties("not-the-secret"));
    List<Check> checks = List.of(check("cluster", "cluster:local", null, "view"));

    StepVerifier.create(wrongSecretClient.evaluate(subject("alice"), checks))
        .expectError(AuthZenPdpException.class)
        .verify(Duration.ofSeconds(30));
  }

  @Test
  @DisplayName("Mapper + evaluator + Keycloak: bob only sees public topics of the cluster")
  void shouldFilterTopicsThroughTheWholePep() {
    AuthZenProperties props = properties(KeycloakContainer.PEP_CLIENT_SECRET);
    props.setResourceIdTemplate("{type}:{cluster}");
    var evaluator = new AuthZenAccessEvaluator(props, client,
        new AuthZenRequestMapper(props.getParsedResourceIdTemplate()),
        new AuthZenSubjectResolver(props.getSubject(), "oauth2"));
    var bob = UsernamePasswordAuthenticationToken.authenticated("bob", null, List.of());

    StepVerifier.create(evaluator.filter(
                List.of("public-a", "private-b", "public-c"),
                topic -> AccessContext.builder().cluster("local").topicActions(topic, TopicAction.VIEW).build())
            .contextWrite(ReactiveSecurityContextHolder.withAuthentication(bob)))
        .expectNext(List.of("public-a", "public-c"))
        .verifyComplete();
  }

  private static AuthZenProperties properties(String clientSecret) {
    var oauth = new ClustersProperties.OauthConfig();
    oauth.setTokenUrl(KEYCLOAK.tokenUrl());
    oauth.setClientId(KeycloakContainer.PEP_CLIENT_ID);
    oauth.setClientSecret(clientSecret);

    var props = new AuthZenProperties();
    props.setEnabled(true);
    props.setUrl(KEYCLOAK.authzenUrl());
    props.setTimeout(Duration.ofSeconds(10));
    props.setOauth2(oauth);
    props.validate();
    return props;
  }

  private static AuthZenModel.Subject subject(String username) {
    return new AuthZenModel.Subject("user", username, Map.of());
  }

  private static Check check(String type, String id, String name, String action) {
    Map<String, Object> properties = name == null ? Map.of() : Map.of("name", name);
    return new Check(new AuthZenModel.Resource(type, id, properties), new AuthZenModel.Action(action));
  }

  private static String claim(String jwt, String claim) throws Exception {
    String payload = new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8);
    return new ObjectMapper().readTree(payload).get(claim).asText();
  }
}
