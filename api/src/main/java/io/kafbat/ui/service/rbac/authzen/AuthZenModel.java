package io.kafbat.ui.service.rbac.authzen;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import jakarta.annotation.Nullable;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Wire model of the OpenID AuthZEN 1.0 Access Evaluation API (single and batch).
 */
public final class AuthZenModel {

  private AuthZenModel() {
  }

  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  public record Subject(String type, String id, Map<String, Object> properties) {
    public Subject {
      properties = immutableWithoutNulls(properties);
    }
  }

  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  public record Resource(String type, String id, Map<String, Object> properties) {
    public Resource {
      properties = immutableWithoutNulls(properties);
    }
  }

  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  public record Action(String name) {
  }

  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  public record EvaluationRequest(Subject subject, Resource resource, Action action) {
  }

  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  public record EvaluationItem(Resource resource, Action action) {
  }

  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  public record Options(@JsonProperty("evaluations_semantic") String evaluationsSemantic) {
    public static final Options EXECUTE_ALL = new Options("execute_all");
  }

  @JsonInclude(JsonInclude.Include.NON_EMPTY)
  public record EvaluationsRequest(Subject subject, List<EvaluationItem> evaluations, Options options) {
  }

  @JsonIgnoreProperties(ignoreUnknown = true)
  public record DecisionResponse(JsonNode decision) {
  }

  @JsonIgnoreProperties(ignoreUnknown = true)
  public record EvaluationsResponse(List<DecisionResponse> evaluations) {
  }

  /**
   * A decision permits only when it is the JSON boolean {@code true}. Anything else (a string, a number, null, a
   * missing field) is a deny.
   */
  public static boolean isPermit(@Nullable JsonNode decision) {
    return decision != null && decision.isBoolean() && decision.booleanValue();
  }

  /**
   * An immutable map without null keys and values. A map without nulls is passed to {@link Map#copyOf}, which returns
   * an already immutable one ({@code Map.of(...)}) as is instead of copying it.
   */
  private static Map<String, Object> immutableWithoutNulls(@Nullable Map<String, Object> source) {
    if (source == null || source.isEmpty()) {
      return Collections.emptyMap();
    }
    if (!hasNulls(source)) {
      return Map.copyOf(source);
    }
    Map<String, Object> filtered = HashMap.newHashMap(source.size());
    source.forEach((key, value) -> {
      if (key != null && value != null) {
        filtered.put(key, value);
      }
    });
    return filtered.isEmpty() ? Collections.emptyMap() : Map.copyOf(filtered);
  }

  // iterates instead of containsKey(null)/containsValue(null): immutable maps reject null lookups
  private static boolean hasNulls(Map<String, Object> map) {
    for (Map.Entry<String, Object> entry : map.entrySet()) {
      if (entry.getKey() == null || entry.getValue() == null) {
        return true;
      }
    }
    return false;
  }
}
