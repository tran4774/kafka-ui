package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.security.access.AccessDeniedException;

class AuthZenModelTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  @Test
  void shouldSerializeSingleEvaluationRequest() throws Exception {
    var request = new AuthZenModel.EvaluationRequest(
        new AuthZenModel.Subject("user", "alice", Map.of("email", "alice@example.com")),
        new AuthZenModel.Resource("topic", "local/orders", Map.of("cluster", "local", "name", "orders")),
        new AuthZenModel.Action("view"));

    JsonNode json = MAPPER.readTree(MAPPER.writeValueAsString(request));

    assertThat(json).isEqualTo(MAPPER.readTree("""
        {"subject":{"type":"user","id":"alice","properties":{"email":"alice@example.com"}},
         "resource":{"type":"topic","id":"local/orders","properties":{"cluster":"local","name":"orders"}},
         "action":{"name":"view"}}"""));
  }

  @Test
  void shouldSerializeBatchEvaluationsRequest() throws Exception {
    var request = new AuthZenModel.EvaluationsRequest(
        new AuthZenModel.Subject("user", "alice", null),
        List.of(
            new AuthZenModel.EvaluationItem(
                new AuthZenModel.Resource("cluster", "local", Map.of("cluster", "local")),
                new AuthZenModel.Action("view")),
            new AuthZenModel.EvaluationItem(
                new AuthZenModel.Resource("topic", "local/orders", Map.of("cluster", "local", "name", "orders")),
                new AuthZenModel.Action("view"))),
        AuthZenModel.Options.EXECUTE_ALL);

    JsonNode json = MAPPER.readTree(MAPPER.writeValueAsString(request));

    assertThat(json).isEqualTo(MAPPER.readTree("""
        {"subject":{"type":"user","id":"alice"},
         "evaluations":[
           {"resource":{"type":"cluster","id":"local","properties":{"cluster":"local"}},
            "action":{"name":"view"}},
           {"resource":{"type":"topic","id":"local/orders","properties":{"cluster":"local","name":"orders"}},
            "action":{"name":"view"}}],
         "options":{"evaluations_semantic":"execute_all"}}"""));
  }

  @Test
  @DisplayName("PDP-14")
  void shouldOmitEmptyOrNullPropertiesFromJson() throws Exception {
    var withNull = new AuthZenModel.Resource("applicationconfig", "applicationconfig", null);
    var withEmpty = new AuthZenModel.Resource("applicationconfig", "applicationconfig", Map.of());

    assertThat(MAPPER.readTree(MAPPER.writeValueAsString(withNull)).has("properties")).isFalse();
    assertThat(MAPPER.readTree(MAPPER.writeValueAsString(withEmpty)).has("properties")).isFalse();
    assertThat(MAPPER.readTree(MAPPER.writeValueAsString(new AuthZenModel.Subject("user", "a", Map.of())))
        .has("properties")).isFalse();
  }

  @Test
  void shouldUseSnakeCaseForEvaluationsSemantic() throws Exception {
    String json = MAPPER.writeValueAsString(AuthZenModel.Options.EXECUTE_ALL);

    assertThat(json).isEqualTo("{\"evaluations_semantic\":\"execute_all\"}");
  }

  @Test
  void shouldSerializeNestedStructuresInProperties() throws Exception {
    var subject = new AuthZenModel.Subject("user", "alice",
        Map.of("authorities", List.of("g1", "g2"), "address", Map.of("city", "Hanoi")));

    JsonNode json = MAPPER.readTree(MAPPER.writeValueAsString(subject));

    assertThat(json.at("/properties/authorities").isArray()).isTrue();
    assertThat(json.at("/properties/authorities/1").asText()).isEqualTo("g2");
    assertThat(json.at("/properties/address/city").asText()).isEqualTo("Hanoi");
  }

  @Test
  void shouldDropNullValuesFromProperties() {
    Map<String, Object> props = new HashMap<>();
    props.put("cluster", "local");
    props.put("name", null);

    var resource = new AuthZenModel.Resource("topic", "local/orders", props);
    var subject = new AuthZenModel.Subject("user", "alice", props);

    assertThat(resource.properties()).containsExactly(Map.entry("cluster", "local"));
    assertThat(subject.properties()).containsExactly(Map.entry("cluster", "local"));
  }

  @Test
  void shouldNormalizeNullPropertiesToEmptyMap() {
    assertThat(new AuthZenModel.Resource("topic", "x", null).properties()).isEmpty();
    assertThat(new AuthZenModel.Subject("user", "x", null).properties()).isEmpty();
  }

  @Test
  void shouldCopyPropertiesDefensively() {
    Map<String, Object> props = new HashMap<>();
    props.put("cluster", "local");
    var resource = new AuthZenModel.Resource("topic", "local/orders", props);

    props.put("name", "mutated");

    assertThat(resource.properties()).containsExactly(Map.entry("cluster", "local"));
    assertThatThrownBy(() -> resource.properties().put("x", "y")).isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void shouldHaveValueEqualityIgnoringPropertyInsertionOrder() {
    Map<String, Object> first = new HashMap<>();
    first.put("a", 1);
    first.put("b", 2);
    Map<String, Object> second = new HashMap<>();
    second.put("b", 2);
    second.put("a", 1);

    var s1 = new AuthZenModel.Subject("user", "alice", first);
    var s2 = new AuthZenModel.Subject("user", "alice", second);

    assertThat(s1).isEqualTo(s2).hasSameHashCodeAs(s2);
  }

  @Test
  void shouldDeserializeDecisionResponseIgnoringUnknownFields() throws Exception {
    var response = MAPPER.readValue("{\"decision\":true,\"context\":{\"reason\":\"ok\"}}",
        AuthZenModel.DecisionResponse.class);

    assertThat(AuthZenModel.isPermit(response.decision())).isTrue();
  }

  @Test
  void shouldDeserializeEvaluationsResponse() throws Exception {
    var response = MAPPER.readValue(
        "{\"evaluations\":[{\"decision\":true},{\"decision\":false,\"context\":{}},{}],\"extra\":1}",
        AuthZenModel.EvaluationsResponse.class);

    assertThat(response.evaluations()).hasSize(3);
    assertThat(response.evaluations().stream().map(d -> AuthZenModel.isPermit(d.decision())).toList())
        .containsExactly(true, false, false);
  }

  @ParameterizedTest(name = "decision {0} -> {1}")
  @CsvSource(delimiter = '|', value = {
      "true    | true",
      "false   | false",
      "\"true\" | false",
      "1       | false",
      "0       | false",
      "null    | false",
      "{}      | false",
      "[true]  | false",
  })
  @DisplayName("PDP-07")
  void shouldPermitOnlyBooleanTrue(String decisionJson, boolean expected) throws Exception {
    JsonNode decision = MAPPER.readTree(decisionJson);

    assertThat(AuthZenModel.isPermit(decision)).isEqualTo(expected);
  }

  @Test
  @DisplayName("PDP-07")
  void shouldNotPermitWhenDecisionMissing() throws Exception {
    JsonNode body = MAPPER.readTree("{}");

    assertThat(AuthZenModel.isPermit(null)).isFalse();
    assertThat(AuthZenModel.isPermit(body.get("decision"))).isFalse();
    assertThat(AuthZenModel.isPermit(body.path("decision"))).isFalse();
  }

  @Test
  void shouldBuildDecisionKeyFromSubjectAndCheck() {
    var subject = new AuthZenModel.Subject("user", "alice", Map.of());
    var check = new Check(new AuthZenModel.Resource("topic", "local/orders", Map.of("cluster", "local")),
        new AuthZenModel.Action("view"));

    DecisionKey key = DecisionKey.of(subject, check);

    assertThat(key.subject()).isEqualTo(subject);
    assertThat(key.resource()).isEqualTo(check.resource());
    assertThat(key.action()).isEqualTo(check.action());
    assertThat(key.check()).isEqualTo(check);
  }

  @Test
  @DisplayName("EVA-07")
  void shouldDifferDecisionKeyWhenSubjectIdDiffers() {
    var check = sampleCheck();

    var alice = DecisionKey.of(new AuthZenModel.Subject("user", "alice", Map.of()), check);
    var bob = DecisionKey.of(new AuthZenModel.Subject("user", "bob", Map.of()), check);

    assertThat(alice).isNotEqualTo(bob);
  }

  @Test
  @DisplayName("EVA-07")
  void shouldDifferDecisionKeyWhenSubjectPropertiesDiffer() {
    var check = sampleCheck();

    var admin = DecisionKey.of(
        new AuthZenModel.Subject("user", "alice", Map.of("authorities", List.of("admin"))), check);
    var viewer = DecisionKey.of(
        new AuthZenModel.Subject("user", "alice", Map.of("authorities", List.of("viewer"))), check);
    var none = DecisionKey.of(new AuthZenModel.Subject("user", "alice", Map.of()), check);

    assertThat(admin).isNotEqualTo(viewer).isNotEqualTo(none);
    assertThat(viewer).isNotEqualTo(none);
  }

  @Test
  void shouldHaveEqualDecisionKeysForEqualInputs() {
    var key1 = DecisionKey.of(new AuthZenModel.Subject("user", "alice", Map.of("email", "a@x")), sampleCheck());
    var key2 = DecisionKey.of(new AuthZenModel.Subject("user", "alice", Map.of("email", "a@x")), sampleCheck());

    assertThat(key1).isEqualTo(key2).hasSameHashCodeAs(key2);
  }

  @Test
  void shouldDifferDecisionKeyWhenResourceOrActionDiffers() {
    var subject = new AuthZenModel.Subject("user", "alice", Map.of());
    var base = sampleCheck();
    var otherAction = new Check(base.resource(), new AuthZenModel.Action("edit"));
    var otherResource = new Check(new AuthZenModel.Resource("topic", "local/other", Map.of()), base.action());

    assertThat(DecisionKey.of(subject, base))
        .isNotEqualTo(DecisionKey.of(subject, otherAction))
        .isNotEqualTo(DecisionKey.of(subject, otherResource));
  }

  @Test
  void shouldCreatePdpExceptionWithFixedMessage() {
    var ex = new AuthZenPdpException();

    assertThat(ex).isInstanceOf(AccessDeniedException.class);
    assertThat(ex).hasMessage("Authorization service unavailable").hasNoCause();
  }

  @Test
  void shouldCreatePdpExceptionWithCauseAndFixedMessage() {
    var cause = new IllegalStateException("connection refused to pdp.internal");

    var ex = new AuthZenPdpException(cause);

    assertThat(ex).isInstanceOf(AccessDeniedException.class);
    assertThat(ex).hasMessage("Authorization service unavailable").hasCause(cause);
  }

  private static Check sampleCheck() {
    return new Check(new AuthZenModel.Resource("topic", "local/orders", Map.of("cluster", "local")),
        new AuthZenModel.Action("view"));
  }
}
