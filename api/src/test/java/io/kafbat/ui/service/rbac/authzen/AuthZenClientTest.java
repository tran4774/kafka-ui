package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.kafbat.ui.config.ClustersProperties;
import io.kafbat.ui.exception.OAuthTokenFetchException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.IntStream;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.test.StepVerifier;

class AuthZenClientTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private static final String SINGLE_PATH = "/access/v1/evaluation";
  private static final String BATCH_PATH = "/access/v1/evaluations";
  private static final String REQUEST_ID = "X-Request-ID";
  private static final String GENERIC_MESSAGE = "Authorization service unavailable";
  private static final Duration VERIFY_TIMEOUT = Duration.ofSeconds(10);

  private static final AuthZenModel.Subject ALICE =
      new AuthZenModel.Subject("user", "alice", Map.of("email", "alice@example.com"));

  private MockWebServer pdp;
  private MockWebServer tokenServer;

  private Logger clientLogger;
  private Level clientLoggerLevel;
  private ListAppender<ILoggingEvent> clientLogs;

  @BeforeEach
  void setUp() throws IOException {
    pdp = new MockWebServer();
    pdp.start();
    tokenServer = new MockWebServer();
    tokenServer.start();

    clientLogger = (Logger) LoggerFactory.getLogger(AuthZenClient.class);
    clientLoggerLevel = clientLogger.getLevel();
    clientLogger.setLevel(Level.DEBUG);
    clientLogs = attach(clientLogger);
  }

  @AfterEach
  void tearDown() throws IOException {
    clientLogger.detachAppender(clientLogs);
    clientLogs.stop();
    clientLogger.setLevel(clientLoggerLevel);

    pdp.shutdown();
    tokenServer.shutdown();
  }

  // ---------------------------------------------------------------------------------------------------------------
  // PDP-01 .. PDP-04: request shape, batching, chunking
  // ---------------------------------------------------------------------------------------------------------------

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  @DisplayName("PDP-01")
  void shouldSendSingleEvaluation(boolean decision) throws Exception {
    pdp.enqueue(jsonResponse("{\"decision\":" + decision + "}"));

    StepVerifier.create(client().evaluate(ALICE, List.of(topic("orders", "view"))))
        .expectNext(List.of(decision))
        .verifyComplete();

    assertThat(pdp.getRequestCount()).isEqualTo(1);
    RecordedRequest sent = pdp.takeRequest();
    assertThat(sent.getMethod()).isEqualTo("POST");
    assertThat(sent.getPath()).isEqualTo(SINGLE_PATH);
    assertThat(sent.getHeader("Content-Type")).startsWith("application/json");
    assertThat(sent.getHeader("Accept")).contains("application/json");
    assertThat(body(sent)).isEqualTo(MAPPER.readTree("""
        {"subject":{"type":"user","id":"alice","properties":{"email":"alice@example.com"}},
         "resource":{"type":"topic","id":"local/orders","properties":{"cluster":"local","name":"orders"}},
         "action":{"name":"view"}}"""));
  }

  @Test
  @DisplayName("PDP-02")
  void shouldSendBatchInOrder() throws Exception {
    pdp.enqueue(jsonResponse("""
        {"evaluations":[{"decision":true},{"decision":false},{"decision":true}]}"""));

    StepVerifier.create(client().evaluate(ALICE, List.of(
            cluster("view"), topic("orders", "view"), topic("orders", "messages_read"))))
        .expectNext(List.of(true, false, true))
        .verifyComplete();

    assertThat(pdp.getRequestCount()).isEqualTo(1);
    RecordedRequest sent = pdp.takeRequest();
    assertThat(sent.getMethod()).isEqualTo("POST");
    assertThat(sent.getPath()).isEqualTo(BATCH_PATH);
    assertThat(sent.getHeader("Content-Type")).startsWith("application/json");
    assertThat(sent.getHeader("Accept")).contains("application/json");
    JsonNode sentBody = body(sent);
    assertThat(sentBody).isEqualTo(MAPPER.readTree("""
        {"subject":{"type":"user","id":"alice","properties":{"email":"alice@example.com"}},
         "evaluations":[
           {"resource":{"type":"cluster","id":"local","properties":{"cluster":"local"}},
            "action":{"name":"view"}},
           {"resource":{"type":"topic","id":"local/orders","properties":{"cluster":"local","name":"orders"}},
            "action":{"name":"view"}},
           {"resource":{"type":"topic","id":"local/orders","properties":{"cluster":"local","name":"orders"}},
            "action":{"name":"messages_read"}}],
         "options":{"evaluations_semantic":"execute_all"}}"""));
    // the subject travels once, at the top level
    sentBody.get("evaluations").forEach(item -> assertThat(item.has("subject")).isFalse());
  }

  @Test
  @DisplayName("PDP-03")
  void shouldChunkBatchesRespectingConcurrency() {
    List<Integer> chunkSizes = new CopyOnWriteArrayList<>();
    pdp.setDispatcher(dispatcher(request -> {
      JsonNode items = json(request).get("evaluations");
      chunkSizes.add(items.size());
      MockResponse response = jsonResponse(evaluationsBody(items));
      // the first chunk answers last, so completion order differs from request order
      return "local/t0".equals(items.get(0).at("/resource/id").asText())
          ? response.setBodyDelay(300, TimeUnit.MILLISECONDS)
          : response;
    }));
    AuthZenProperties props = props();
    props.getBatch().setSize(50);
    props.getBatch().setConcurrency(4);

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(120)))
        .expectNext(expectedDecisions(120))
        .verifyComplete();

    assertThat(pdp.getRequestCount()).isEqualTo(3);
    assertThat(chunkSizes).containsExactlyInAnyOrder(50, 50, 20);
  }

  @Test
  @DisplayName("PDP-03")
  void shouldNeverExceedConfiguredConcurrency() {
    AtomicInteger inFlight = new AtomicInteger();
    AtomicInteger maxInFlight = new AtomicInteger();
    pdp.setDispatcher(dispatcher(request -> {
      maxInFlight.accumulateAndGet(inFlight.incrementAndGet(), Math::max);
      try {
        Thread.sleep(150);
        return jsonResponse(evaluationsBody(json(request).get("evaluations")));
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return new MockResponse().setResponseCode(500);
      } finally {
        inFlight.decrementAndGet();
      }
    }));
    AuthZenProperties props = props();
    props.getBatch().setSize(10);
    props.getBatch().setConcurrency(2);

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(60)))
        .expectNext(expectedDecisions(60))
        .verifyComplete();

    assertThat(pdp.getRequestCount()).isEqualTo(6);
    // the cap is reached (requests do run in parallel) and never exceeded
    assertThat(maxInFlight.get()).isEqualTo(2);
  }

  @Test
  @DisplayName("PDP-03")
  void shouldUseSingleEndpointForTrailingSingleItemChunk() {
    List<String> paths = new CopyOnWriteArrayList<>();
    pdp.setDispatcher(dispatcher(request -> {
      paths.add(request.getPath());
      return SINGLE_PATH.equals(request.getPath())
          ? jsonResponse("{\"decision\":" + isPermitted(json(request).at("/resource/id").asText()) + "}")
          : jsonResponse(evaluationsBody(json(request).get("evaluations")));
    }));
    AuthZenProperties props = props();
    props.getBatch().setSize(50);

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(51)))
        .expectNext(expectedDecisions(51))
        .verifyComplete();

    assertThat(paths).containsExactlyInAnyOrder(BATCH_PATH, SINGLE_PATH);
  }

  @Test
  @DisplayName("PDP-04")
  void shouldUseSingleCallsWhenBatchDisabled() {
    List<String> paths = new CopyOnWriteArrayList<>();
    pdp.setDispatcher(dispatcher(request -> {
      paths.add(request.getPath());
      String id = json(request).at("/resource/id").asText();
      MockResponse response = jsonResponse("{\"decision\":" + isPermitted(id) + "}");
      // the first check answers last, so completion order differs from request order
      return "local/t0".equals(id) ? response.setBodyDelay(300, TimeUnit.MILLISECONDS) : response;
    }));
    AuthZenProperties props = props();
    props.getBatch().setEnabled(false);

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(3)))
        .expectNext(expectedDecisions(3))
        .verifyComplete();

    assertThat(pdp.getRequestCount()).isEqualTo(3);
    assertThat(paths).containsOnly(SINGLE_PATH);
  }

  @Test
  @DisplayName("PDP-01")
  void shouldUseConfiguredBaseUrlAndPaths() throws Exception {
    pdp.enqueue(jsonResponse("{\"decision\":true}"));
    pdp.enqueue(jsonResponse("{\"evaluations\":[{\"decision\":true},{\"decision\":true}]}"));
    AuthZenProperties props = props();
    props.setUrl(pdp.url("/pdp/").toString());
    props.setEvaluationPath("/v2/eval");
    props.setEvaluationsPath("/v2/evals");
    AuthZenClient client = new AuthZenClient(props);

    StepVerifier.create(client.evaluate(ALICE, checks(1))).expectNext(List.of(true)).verifyComplete();
    StepVerifier.create(client.evaluate(ALICE, checks(2))).expectNext(List.of(true, true)).verifyComplete();

    assertThat(pdp.takeRequest().getPath()).isEqualTo("/pdp/v2/eval");
    assertThat(pdp.takeRequest().getPath()).isEqualTo("/pdp/v2/evals");
  }

  // ---------------------------------------------------------------------------------------------------------------
  // PDP-05, PDP-06: headers and OAuth
  // ---------------------------------------------------------------------------------------------------------------

  @Test
  @DisplayName("PDP-05")
  void shouldSendUniqueRequestIds() throws Exception {
    pdp.setDispatcher(dispatcher(request -> jsonResponse("{\"decision\":true}")));
    AuthZenProperties props = props();
    props.getBatch().setEnabled(false);
    AuthZenClient client = new AuthZenClient(props);

    StepVerifier.create(client.evaluate(ALICE, checks(5))).expectNextCount(1).verifyComplete();
    StepVerifier.create(client.evaluate(ALICE, checks(2))).expectNextCount(1).verifyComplete();

    Set<String> ids = new HashSet<>();
    for (RecordedRequest request : takeRequests(pdp, 7)) {
      String id = request.getHeader(REQUEST_ID);
      assertThat(id).isNotNull();
      assertThat(UUID.fromString(id)).hasToString(id);
      ids.add(id);
    }
    assertThat(ids).hasSize(7);
  }

  @Test
  @DisplayName("PDP-06")
  void shouldSendStaticHeadersAndBearerToken() throws Exception {
    tokenServer.enqueue(tokenResponse("bearer-token-1"));
    pdp.enqueue(jsonResponse("{\"decision\":true}"));
    pdp.enqueue(jsonResponse("{\"decision\":false}"));
    AuthZenProperties props = props();
    props.setHeaders(Map.of("X-Api-Key", "k"));
    props.setOauth2(oauth("client-secret-value"));
    AuthZenClient client = new AuthZenClient(props);

    StepVerifier.create(client.evaluate(ALICE, checks(1))).expectNext(List.of(true)).verifyComplete();
    StepVerifier.create(client.evaluate(ALICE, checks(1))).expectNext(List.of(false)).verifyComplete();

    // the token is fetched once and reused
    assertThat(tokenServer.getRequestCount()).isEqualTo(1);
    RecordedRequest tokenRequest = tokenServer.takeRequest();
    assertThat(tokenRequest.getMethod()).isEqualTo("POST");
    assertThat(tokenRequest.getPath()).isEqualTo("/oauth/token");
    assertThat(tokenRequest.getHeader("Content-Type")).contains("application/x-www-form-urlencoded");
    assertThat(tokenRequest.getBody().readUtf8())
        .contains("grant_type=client_credentials")
        .contains("client_id=pep")
        .contains("client_secret=client-secret-value");

    for (RecordedRequest sent : takeRequests(pdp, 2)) {
      assertThat(sent.getHeader("X-Api-Key")).isEqualTo("k");
      assertThat(sent.getHeader("Authorization")).isEqualTo("Bearer bearer-token-1");
      assertThat(sent.getHeader(REQUEST_ID)).isNotBlank();
    }
  }

  @Test
  @DisplayName("PDP-06")
  void shouldSkipOauth2WhenCredentialsAreBlank() throws Exception {
    pdp.enqueue(jsonResponse("{\"decision\":true}"));
    ClustersProperties.OauthConfig oauth = oauth("client-secret-value");
    oauth.setClientId("  ");
    AuthZenProperties props = props();
    props.setOauth2(oauth);

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(1)))
        .expectNext(List.of(true))
        .verifyComplete();

    assertThat(tokenServer.getRequestCount()).isZero();
    assertThat(pdp.takeRequest().getHeader("Authorization")).isNull();
  }

  @Test
  @DisplayName("PDP-08")
  void shouldRetryOnceWithFreshTokenWhenPdpReturns401() throws Exception {
    tokenServer.enqueue(tokenResponse("token-1"));
    tokenServer.enqueue(tokenResponse("token-2"));
    pdp.setDispatcher(dispatcher(request -> "Bearer token-1".equals(request.getHeader("Authorization"))
        ? new MockResponse().setResponseCode(401)
        : jsonResponse("{\"decision\":true}")));
    AuthZenProperties props = props();
    props.setOauth2(oauth("client-secret-value"));

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(1)))
        .expectNext(List.of(true))
        .verifyComplete();

    assertThat(tokenServer.getRequestCount()).isEqualTo(2);
    assertThat(pdp.getRequestCount()).isEqualTo(2);
  }

  // ---------------------------------------------------------------------------------------------------------------
  // PDP-07 .. PDP-12: failure handling
  // ---------------------------------------------------------------------------------------------------------------

  @ParameterizedTest(name = "[{index}] {0}")
  @ValueSource(strings = {"{\"decision\":\"true\"}", "{\"decision\":1}", "{\"decision\":null}", "{}"})
  @DisplayName("PDP-07")
  void shouldTreatNonBooleanDecisionAsDeny(String responseBody) throws Exception {
    pdp.enqueue(jsonResponse(responseBody));

    StepVerifier.create(client().evaluate(ALICE, checks(1)))
        .expectNext(List.of(false))
        .verifyComplete();

    String requestId = pdp.takeRequest().getHeader(REQUEST_ID);
    List<ILoggingEvent> warnings = events(clientLogs, Level.WARN);
    assertThat(warnings).hasSize(1);
    assertThat(warnings.get(0).getFormattedMessage()).contains(requestId);
  }

  @Test
  @DisplayName("PDP-07")
  void shouldTreatNonBooleanDecisionAsDenyInBatch() throws Exception {
    pdp.enqueue(jsonResponse("""
        {"evaluations":[{"decision":true},{"decision":"true"},{"decision":1},{"decision":null},{},null,
                        {"decision":false}]}"""));

    StepVerifier.create(client().evaluate(ALICE, checks(7)))
        .expectNext(List.of(true, false, false, false, false, false, false))
        .verifyComplete();

    String requestId = pdp.takeRequest().getHeader(REQUEST_ID);
    List<ILoggingEvent> warnings = events(clientLogs, Level.WARN);
    assertThat(warnings).hasSize(1);
    assertThat(warnings.get(0).getFormattedMessage()).contains(requestId);
  }

  @ParameterizedTest
  @ValueSource(ints = {400, 401, 403, 404, 500})
  @DisplayName("PDP-08")
  void shouldFailOnHttpError(int status) throws Exception {
    // an error status never permits, whatever the body claims
    pdp.enqueue(jsonResponse("{\"decision\":true}").setResponseCode(status));

    StepVerifier.create(client().evaluate(ALICE, checks(1)))
        .expectErrorSatisfies(error -> {
          assertThat(error).isInstanceOf(AuthZenPdpException.class).hasMessage(GENERIC_MESSAGE);
          assertThat(error.getCause()).isInstanceOfSatisfying(WebClientResponseException.class,
              cause -> assertThat(cause.getStatusCode().value()).isEqualTo(status));
        })
        .verify(VERIFY_TIMEOUT);

    // no retry
    assertThat(pdp.getRequestCount()).isEqualTo(1);
    String requestId = pdp.takeRequest().getHeader(REQUEST_ID);
    List<ILoggingEvent> warnings = events(clientLogs, Level.WARN);
    assertThat(warnings).hasSize(1);
    assertThat(warnings.get(0).getFormattedMessage())
        .contains("status=" + status)
        .contains(requestId);
  }

  @Test
  @DisplayName("PDP-08")
  void shouldFailOnHttpErrorInBatch() {
    pdp.enqueue(jsonResponse("{\"evaluations\":[{\"decision\":true},{\"decision\":true}]}").setResponseCode(503));

    StepVerifier.create(client().evaluate(ALICE, checks(2)))
        .expectError(AuthZenPdpException.class)
        .verify(VERIFY_TIMEOUT);

    assertThat(pdp.getRequestCount()).isEqualTo(1);
  }

  @Test
  @DisplayName("PDP-08")
  void shouldFailFastWhenOneChunkFails() {
    pdp.setDispatcher(dispatcher(request -> "local/t0".equals(
        json(request).get("evaluations").get(0).at("/resource/id").asText())
        ? new MockResponse().setResponseCode(500)
        : jsonResponse(evaluationsBody(json(request).get("evaluations")))));
    AuthZenProperties props = props();
    props.getBatch().setSize(10);

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(30)))
        .expectError(AuthZenPdpException.class)
        .verify(VERIFY_TIMEOUT);
  }

  @Test
  @DisplayName("PDP-08")
  void shouldFailWhenPdpIsUnreachable() throws IOException {
    MockWebServer closed = new MockWebServer();
    closed.start();
    String closedUrl = closed.url("/").toString();
    closed.shutdown();
    AuthZenProperties props = props();
    props.setUrl(closedUrl);

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(1)))
        .expectErrorSatisfies(error -> assertThat(error)
            .isInstanceOf(AuthZenPdpException.class)
            .hasMessage(GENERIC_MESSAGE)
            .hasCauseInstanceOf(WebClientRequestException.class))
        .verify(VERIFY_TIMEOUT);

    assertThat(events(clientLogs, Level.WARN)).hasSize(1);
  }

  @Test
  @DisplayName("PDP-09")
  void shouldFailOnTimeout() {
    pdp.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE));
    AuthZenProperties props = props();
    props.setTimeout(Duration.ofMillis(300));

    Duration elapsed = StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(1)))
        .expectErrorSatisfies(error -> assertThat(error)
            .isInstanceOf(AuthZenPdpException.class)
            .hasMessage(GENERIC_MESSAGE))
        .verify(Duration.ofSeconds(5));

    assertThat(elapsed).isLessThan(Duration.ofSeconds(3));
    assertThat(events(clientLogs, Level.WARN)).hasSize(1);
  }

  @Test
  @DisplayName("PDP-09")
  void shouldFailOnTimeoutWhenResponseBodyIsDelayed() {
    pdp.enqueue(jsonResponse("{\"decision\":true}").setBodyDelay(1500, TimeUnit.MILLISECONDS));
    AuthZenProperties props = props();
    props.setTimeout(Duration.ofMillis(300));

    Duration elapsed = StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(1)))
        .expectError(AuthZenPdpException.class)
        .verify(Duration.ofSeconds(5));

    assertThat(elapsed).isLessThan(Duration.ofMillis(1200));
  }

  @Test
  @DisplayName("PDP-09")
  void shouldFailOnTimeoutWhileFetchingToken() {
    tokenServer.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE));
    AuthZenProperties props = props();
    props.setTimeout(Duration.ofMillis(300));
    props.setOauth2(oauth("client-secret-value"));

    Duration elapsed = StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(1)))
        .expectError(AuthZenPdpException.class)
        .verify(Duration.ofSeconds(5));

    assertThat(elapsed).isLessThan(Duration.ofSeconds(3));
    assertThat(pdp.getRequestCount()).isZero();
  }

  @ParameterizedTest(name = "[{index}] {0}")
  @ValueSource(strings = {"not json", "[]", "\"decision\"", "42", "true", "{\"decision\":", "", "null"})
  @DisplayName("PDP-10")
  void shouldFailOnMalformedJson(String responseBody) {
    pdp.enqueue(jsonResponse(responseBody));

    StepVerifier.create(client().evaluate(ALICE, checks(1)))
        .expectErrorSatisfies(error -> assertThat(error)
            .isInstanceOf(AuthZenPdpException.class)
            .hasMessage(GENERIC_MESSAGE))
        .verify(VERIFY_TIMEOUT);

    assertThat(pdp.getRequestCount()).isEqualTo(1);
    assertThat(events(clientLogs, Level.WARN)).hasSize(1);
  }

  @ParameterizedTest(name = "[{index}] {0}")
  @ValueSource(strings = {"not json", "[true]", "{\"evaluations\":\"nope\"}", "{\"evaluations\":[true]}", ""})
  @DisplayName("PDP-10")
  void shouldFailOnMalformedBatchJson(String responseBody) {
    pdp.enqueue(jsonResponse(responseBody));

    StepVerifier.create(client().evaluate(ALICE, checks(2)))
        .expectError(AuthZenPdpException.class)
        .verify(VERIFY_TIMEOUT);

    assertThat(events(clientLogs, Level.WARN)).hasSize(1);
  }

  @Test
  @DisplayName("PDP-10")
  void shouldFailWhenResponseIsNotJson() {
    pdp.enqueue(new MockResponse().setHeader("Content-Type", "text/plain").setBody("{\"decision\":true}"));

    StepVerifier.create(client().evaluate(ALICE, checks(1)))
        .expectError(AuthZenPdpException.class)
        .verify(VERIFY_TIMEOUT);
  }

  @ParameterizedTest(name = "[{index}] {0}")
  @ValueSource(strings = {
      "{\"evaluations\":[{\"decision\":true},{\"decision\":true}]}",
      "{\"evaluations\":[{\"decision\":true},{\"decision\":true},{\"decision\":true},{\"decision\":true}]}",
      "{\"evaluations\":[]}",
      "{\"evaluations\":null}",
      "{}"})
  @DisplayName("PDP-11")
  void shouldFailOnBatchSizeMismatch(String responseBody) throws Exception {
    pdp.enqueue(jsonResponse(responseBody));

    StepVerifier.create(client().evaluate(ALICE, checks(3)))
        .expectErrorSatisfies(error -> assertThat(error)
            .isInstanceOf(AuthZenPdpException.class)
            .hasMessage(GENERIC_MESSAGE))
        .verify(VERIFY_TIMEOUT);

    String requestId = pdp.takeRequest().getHeader(REQUEST_ID);
    List<ILoggingEvent> warnings = events(clientLogs, Level.WARN);
    assertThat(warnings).hasSize(1);
    assertThat(warnings.get(0).getFormattedMessage()).contains(requestId);
  }

  @ParameterizedTest
  @ValueSource(ints = {401, 500, 200})
  @DisplayName("PDP-12")
  void shouldFailWhenTokenFetchFails(int tokenStatus) {
    // 200 without an access_token is a failure as well
    tokenServer.enqueue(jsonResponse("{\"error\":\"invalid_client\"}").setResponseCode(tokenStatus));
    AuthZenProperties props = props();
    props.setOauth2(oauth("client-secret-value"));

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, checks(1)))
        .expectErrorSatisfies(error -> {
          assertThat(error).isInstanceOf(AuthZenPdpException.class).hasMessage(GENERIC_MESSAGE);
          assertThat(error.getCause()).isInstanceOf(OAuthTokenFetchException.class);
        })
        .verify(VERIFY_TIMEOUT);

    assertThat(pdp.getRequestCount()).isZero();
  }

  // ---------------------------------------------------------------------------------------------------------------
  // PDP-13, PDP-14: degenerate inputs and JSON shape
  // ---------------------------------------------------------------------------------------------------------------

  @Test
  @DisplayName("PDP-13")
  void shouldSkipHttpForEmptyChecks() {
    AuthZenProperties props = props();
    props.setOauth2(oauth("client-secret-value"));

    StepVerifier.create(new AuthZenClient(props).evaluate(ALICE, List.of()))
        .expectNext(List.of())
        .verifyComplete();

    assertThat(pdp.getRequestCount()).isZero();
    assertThat(tokenServer.getRequestCount()).isZero();
  }

  @Test
  @DisplayName("PDP-14")
  void shouldOmitEmptyProperties() throws Exception {
    pdp.enqueue(jsonResponse("{\"decision\":true}"));
    pdp.enqueue(jsonResponse("{\"evaluations\":[{\"decision\":true},{\"decision\":true}]}"));
    AuthZenModel.Subject bare = new AuthZenModel.Subject("user", "alice", null);
    List<Check> singleCheck = List.of(new Check(
        new AuthZenModel.Resource("applicationconfig", "applicationconfig", Map.of()),
        new AuthZenModel.Action("edit")));
    List<Check> twoChecks = List.of(
        new Check(new AuthZenModel.Resource("cluster", "local", null), new AuthZenModel.Action("view")),
        singleCheck.get(0));
    AuthZenClient client = client();

    StepVerifier.create(client.evaluate(bare, singleCheck)).expectNext(List.of(true)).verifyComplete();
    StepVerifier.create(client.evaluate(bare, twoChecks)).expectNextCount(1).verifyComplete();

    JsonNode single = body(pdp.takeRequest());
    assertThat(single).isEqualTo(MAPPER.readTree("""
        {"subject":{"type":"user","id":"alice"},
         "resource":{"type":"applicationconfig","id":"applicationconfig"},
         "action":{"name":"edit"}}"""));
    JsonNode batch = body(pdp.takeRequest());
    assertThat(batch).isEqualTo(MAPPER.readTree("""
        {"subject":{"type":"user","id":"alice"},
         "evaluations":[
           {"resource":{"type":"cluster","id":"local"},"action":{"name":"view"}},
           {"resource":{"type":"applicationconfig","id":"applicationconfig"},"action":{"name":"edit"}}],
         "options":{"evaluations_semantic":"execute_all"}}"""));
  }

  // ---------------------------------------------------------------------------------------------------------------
  // PDP-15: logging
  // ---------------------------------------------------------------------------------------------------------------

  @Test
  @DisplayName("PDP-15")
  void shouldLogDebugSummaryPerCall() throws Exception {
    pdp.enqueue(jsonResponse("{\"evaluations\":[{\"decision\":true},{\"decision\":true},{\"decision\":true}]}"));

    StepVerifier.create(client().evaluate(ALICE, checks(3))).expectNextCount(1).verifyComplete();

    String requestId = pdp.takeRequest().getHeader(REQUEST_ID);
    List<ILoggingEvent> debugs = events(clientLogs, Level.DEBUG);
    assertThat(debugs).hasSize(1);
    assertThat(debugs.get(0).getFormattedMessage())
        .contains("requestId=" + requestId)
        .contains("items=3")
        .contains("status=200")
        .contains("durationMs=");
  }

  @Test
  @DisplayName("PDP-15")
  void shouldNotLogSensitiveData() {
    String email = "alice-private@example.com";
    String group = "secret-group-x";
    String headerValue = "static-header-value";
    String token = "bearer-token-value";
    String clientSecret = "client-secret-value";
    String resourceName = "orders-confidential";
    List<String> sensitive = List.of(email, group, headerValue, token, clientSecret, resourceName);

    Logger appLogger = (Logger) LoggerFactory.getLogger("io.kafbat.ui");
    ListAppender<ILoggingEvent> appLogs = attach(appLogger);
    try {
      tokenServer.enqueue(tokenResponse(token));
      pdp.setDispatcher(dispatcher(request -> SINGLE_PATH.equals(request.getPath())
          ? new MockResponse().setResponseCode(500)
          : jsonResponse("{\"evaluations\":[{\"decision\":true},{\"decision\":false}]}")));
      AuthZenProperties props = props();
      props.setHeaders(Map.of("X-Api-Key", headerValue));
      props.setOauth2(oauth(clientSecret));
      AuthZenClient client = new AuthZenClient(props);
      AuthZenModel.Subject subject = new AuthZenModel.Subject("user", "alice",
          Map.of("email", email, "groups", List.of(group)));
      Check sensitiveCheck = new Check(
          new AuthZenModel.Resource("topic", "local/" + resourceName,
              Map.of("cluster", "local", "name", resourceName)),
          new AuthZenModel.Action("view"));

      // one successful batch call and one failing single call
      StepVerifier.create(client.evaluate(subject, List.of(sensitiveCheck, sensitiveCheck)))
          .expectNextCount(1)
          .verifyComplete();
      StepVerifier.create(client.evaluate(subject, List.of(sensitiveCheck)))
          .expectError(AuthZenPdpException.class)
          .verify(VERIFY_TIMEOUT);

      assertThat(events(clientLogs, Level.DEBUG)).isNotEmpty();
      assertThat(events(clientLogs, Level.WARN)).isNotEmpty();
      assertThat(appLogs.list).isNotEmpty();
      for (ILoggingEvent event : new ArrayList<>(appLogs.list)) {
        String text = event.getFormattedMessage() + "\n" + ThrowableProxyUtil.asString(event.getThrowableProxy());
        assertThat(text).as("log event from %s", event.getLoggerName()).doesNotContain(sensitive);
      }
    } finally {
      appLogger.detachAppender(appLogs);
      appLogs.stop();
    }
  }

  // ---------------------------------------------------------------------------------------------------------------
  // helpers
  // ---------------------------------------------------------------------------------------------------------------

  private AuthZenProperties props() {
    AuthZenProperties props = new AuthZenProperties();
    props.setEnabled(true);
    props.setUrl(pdp.url("/").toString());
    props.setTimeout(Duration.ofSeconds(5));
    return props;
  }

  private AuthZenClient client() {
    return new AuthZenClient(props());
  }

  private ClustersProperties.OauthConfig oauth(String clientSecret) {
    ClustersProperties.OauthConfig oauth = new ClustersProperties.OauthConfig();
    oauth.setTokenUrl(tokenServer.url("/oauth/token").toString());
    oauth.setClientId("pep");
    oauth.setClientSecret(clientSecret);
    return oauth;
  }

  private static MockResponse tokenResponse(String token) {
    return jsonResponse("{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
  }

  private static MockResponse jsonResponse(String body) {
    return new MockResponse()
        .setResponseCode(200)
        .setHeader("Content-Type", "application/json")
        .setBody(body);
  }

  private static Dispatcher dispatcher(Function<RecordedRequest, MockResponse> handler) {
    return new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        return handler.apply(request);
      }
    };
  }

  private static JsonNode json(RecordedRequest request) {
    try {
      return MAPPER.readTree(request.getBody().clone().readUtf8());
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static JsonNode body(RecordedRequest request) throws IOException {
    return MAPPER.readTree(request.getBody().readUtf8());
  }

  private static List<RecordedRequest> takeRequests(MockWebServer server, int count) throws InterruptedException {
    List<RecordedRequest> requests = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      RecordedRequest request = server.takeRequest(2, TimeUnit.SECONDS);
      assertThat(request).as("request #%d", i).isNotNull();
      requests.add(request);
    }
    return requests;
  }

  private static ListAppender<ILoggingEvent> attach(Logger logger) {
    ListAppender<ILoggingEvent> appender = new ListAppender<>();
    appender.start();
    logger.addAppender(appender);
    return appender;
  }

  private static List<ILoggingEvent> events(ListAppender<ILoggingEvent> appender, Level level) {
    return new ArrayList<>(appender.list).stream().filter(event -> event.getLevel() == level).toList();
  }

  private static AuthZenModel.Resource clusterResource() {
    return new AuthZenModel.Resource("cluster", "local", Map.of("cluster", "local"));
  }

  private static Check cluster(String action) {
    return new Check(clusterResource(), new AuthZenModel.Action(action));
  }

  private static Check topic(String name, String action) {
    return new Check(
        new AuthZenModel.Resource("topic", "local/" + name, Map.of("cluster", "local", "name", name)),
        new AuthZenModel.Action(action));
  }

  // Checks on topics t0, t1, ... (resource ids local/t0, ...); the PDP double decides via isPermitted(String)
  private static List<Check> checks(int count) {
    return IntStream.range(0, count).mapToObj(i -> topic("t" + i, "view")).toList();
  }

  private static boolean isPermitted(String resourceId) {
    return Integer.parseInt(resourceId.substring(resourceId.lastIndexOf("/t") + 2)) % 3 != 0;
  }

  private static List<Boolean> expectedDecisions(int count) {
    return IntStream.range(0, count).mapToObj(i -> i % 3 != 0).toList();
  }

  private static String evaluationsBody(JsonNode items) {
    ArrayNode evaluations = MAPPER.createArrayNode();
    for (JsonNode item : items) {
      evaluations.addObject().put("decision", isPermitted(item.at("/resource/id").asText()));
    }
    ObjectNode root = MAPPER.createObjectNode();
    root.set("evaluations", evaluations);
    return root.toString();
  }
}
