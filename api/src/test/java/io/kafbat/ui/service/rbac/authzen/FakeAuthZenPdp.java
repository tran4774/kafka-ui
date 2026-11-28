package io.kafbat.ui.service.rbac.authzen;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.function.BiPredicate;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.jetbrains.annotations.NotNull;

/**
 * A fake AuthZEN PDP for tests. It answers both the single ({@code /access/v1/evaluation}) and the batch
 * ({@code /access/v1/evaluations}) endpoint from a policy {@code (subjectId, evaluation) -> decision}, where an
 * evaluation is the JSON object holding {@code resource} and {@code action}. Every request body is recorded.
 */
public final class FakeAuthZenPdp implements AutoCloseable {

  /**
   * One recorded call: the request path and the evaluations it asked for (one for a single evaluation).
   */
  public record Call(String path, String subjectId, List<JsonNode> evaluations) {
  }

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private final MockWebServer server = new MockWebServer();
  private final ConcurrentLinkedQueue<Call> calls = new ConcurrentLinkedQueue<>();
  private volatile BiPredicate<String, JsonNode> policy = (subject, evaluation) -> true;
  private volatile boolean down;

  public FakeAuthZenPdp() {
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
  }

  public String url() {
    return server.url("/").toString();
  }

  public void policy(BiPredicate<String, JsonNode> policy) {
    this.policy = policy;
  }

  public void down(boolean down) {
    this.down = down;
  }

  public List<Call> calls() {
    return new ArrayList<>(calls);
  }

  /**
   * All evaluations asked for since the last reset, across calls.
   */
  public List<JsonNode> evaluations() {
    return calls.stream().flatMap(call -> call.evaluations().stream()).toList();
  }

  public void reset() {
    calls.clear();
    policy = (subject, evaluation) -> true;
    down = false;
  }

  private MockResponse answer(RecordedRequest request) throws IOException {
    if (down) {
      return new MockResponse().setResponseCode(500);
    }
    JsonNode body = MAPPER.readTree(request.getBody().readUtf8());
    String subject = body.path("subject").path("id").asText();
    String path = request.getPath() == null ? "" : request.getPath();
    ObjectNode response = MAPPER.createObjectNode();
    List<JsonNode> evaluations = new ArrayList<>();
    if (path.endsWith("/evaluations")) {
      ArrayNode decisions = response.putArray("evaluations");
      body.path("evaluations").forEach(item -> {
        evaluations.add(item);
        decisions.addObject().put("decision", policy.test(subject, item));
      });
    } else {
      evaluations.add(body);
      response.put("decision", policy.test(subject, body));
    }
    calls.add(new Call(path, subject, List.copyOf(evaluations)));
    return new MockResponse().setHeader("Content-Type", "application/json").setBody(response.toString());
  }

  @Override
  public void close() throws IOException {
    server.shutdown();
  }
}
