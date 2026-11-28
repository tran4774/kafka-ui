package io.kafbat.ui.service.rbac.authzen;

import com.fasterxml.jackson.databind.JsonNode;
import io.kafbat.ui.config.ClustersProperties;
import io.kafbat.ui.util.WebClientConfigurator;
import jakarta.annotation.Nullable;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.util.StringUtils;
import org.springframework.util.unit.DataSize;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientException;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Policy enforcement point client of the OpenID AuthZEN 1.0 Access Evaluation API.
 *
 * <p>Asks a PDP whether a subject may perform a list of actions on resources, using the single evaluation endpoint
 * for one check and the batch endpoint for several. Every failure to obtain a decision (error status, timeout,
 * unreadable response, token failure) is signalled as {@link AuthZenPdpException}: callers must treat it as a deny.
 */
@Slf4j
public class AuthZenClient {

  private static final String REQUEST_ID_HEADER = "X-Request-ID";

  private final WebClient webClient;
  private final URI evaluationUri;
  private final URI evaluationsUri;
  // checks per PDP call: one when batching is off
  private final int chunkSize;
  private final int concurrency;
  private final Duration timeout;

  public AuthZenClient(AuthZenProperties props) {
    this.evaluationUri = endpoint(props.getUrl(), props.getEvaluationPath());
    this.evaluationsUri = endpoint(props.getUrl(), props.getEvaluationsPath());
    this.chunkSize = props.getBatch().isEnabled() ? Math.max(1, props.getBatch().getSize()) : 1;
    this.concurrency = Math.max(1, props.getBatch().getConcurrency());
    this.timeout = props.getTimeout();
    this.webClient = buildWebClient(props);
  }

  /**
   * Evaluates all checks for the subject.
   *
   * @return one decision per check, in the order of {@code checks}; errors with {@link AuthZenPdpException}
   */
  public Mono<List<Boolean>> evaluate(AuthZenModel.Subject subject, List<Check> checks) {
    if (checks.isEmpty()) {
      return Mono.just(Collections.emptyList());
    }
    if (checks.size() <= chunkSize) {
      return evaluateChunk(subject, checks);
    }
    return Flux.fromIterable(chunks(checks))
        .flatMapSequential(chunk -> evaluateChunk(subject, chunk), concurrency)
        .collectList()
        .map(AuthZenClient::flatten);
  }

  // views, not copies: the checks are only read while the calls run
  private List<List<Check>> chunks(List<Check> checks) {
    List<List<Check>> chunks = new ArrayList<>();
    for (int from = 0; from < checks.size(); from += chunkSize) {
      chunks.add(checks.subList(from, Math.min(from + chunkSize, checks.size())));
    }
    return chunks;
  }

  private Mono<List<Boolean>> evaluateChunk(AuthZenModel.Subject subject, List<Check> chunk) {
    if (chunk.size() == 1) {
      Check check = chunk.get(0);
      return call(evaluationUri,
          new AuthZenModel.EvaluationRequest(subject, check.resource(), check.action()),
          1,
          AuthZenModel.DecisionResponse.class,
          (response, call) -> toDecisions(call, List.of(response)));
    }
    List<AuthZenModel.EvaluationItem> items = chunk.stream()
        .map(check -> new AuthZenModel.EvaluationItem(check.resource(), check.action()))
        .toList();
    return call(evaluationsUri,
        new AuthZenModel.EvaluationsRequest(subject, items, AuthZenModel.Options.EXECUTE_ALL),
        items.size(),
        AuthZenModel.EvaluationsResponse.class,
        (response, call) -> toBatchDecisions(call, response));
  }

  private <R> Mono<List<Boolean>> call(URI uri, Object body, int items, Class<R> responseType,
                                       BiFunction<R, Call, List<Boolean>> toDecisions) {
    return Mono.defer(() -> {
      Call call = new Call(UUID.randomUUID().toString(), items, System.nanoTime());
      return webClient.post()
          .uri(uri)
          .contentType(MediaType.APPLICATION_JSON)
          .accept(MediaType.APPLICATION_JSON)
          .header(REQUEST_ID_HEADER, call.requestId())
          .bodyValue(body)
          .retrieve()
          .toEntity(responseType)
          // bounds the whole exchange: connect, OAuth token fetch, the one 401 retry and reading the body
          .timeout(timeout)
          .map(entity -> {
            HttpStatusCode status = entity.getStatusCode();
            if (!status.is2xxSuccessful()) {
              throw failure(call, status.value(), "UnexpectedStatus",
                  new IllegalStateException("PDP answered with status " + status.value()));
            }
            R responseBody = entity.getBody();
            if (responseBody == null) {
              throw failure(call, status.value(), "EmptyBody", new IllegalStateException("PDP answered without body"));
            }
            log.debug("AuthZEN PDP call: requestId={}, items={}, status={}, durationMs={}",
                call.requestId(), call.items(), status.value(), call.durationMs());
            return toDecisions.apply(responseBody, call);
          })
          .onErrorMap(error -> !(error instanceof AuthZenPdpException), error -> failure(call, error));
    });
  }

  private static List<Boolean> toBatchDecisions(Call call, AuthZenModel.EvaluationsResponse response) {
    List<AuthZenModel.DecisionResponse> evaluations = response.evaluations();
    if (evaluations == null || evaluations.size() != call.items()) {
      int received = evaluations == null ? 0 : evaluations.size();
      throw failure(call, 200, "BatchSizeMismatch", new IllegalStateException(
          "PDP answered with " + received + " evaluations for " + call.items() + " requested"));
    }
    return toDecisions(call, evaluations);
  }

  /**
   * Only the JSON boolean {@code true} permits. Anything else (string, number, null, absent, absent element) is
   * a deny, never an error: the PDP did answer, so the answer is simply not a permit.
   */
  private static List<Boolean> toDecisions(Call call, List<AuthZenModel.DecisionResponse> responses) {
    List<Boolean> decisions = new ArrayList<>(responses.size());
    int nonBoolean = 0;
    for (AuthZenModel.DecisionResponse response : responses) {
      JsonNode decision = response == null ? null : response.decision();
      if (decision == null || !decision.isBoolean()) {
        nonBoolean++;
      }
      decisions.add(AuthZenModel.isPermit(decision));
    }
    if (nonBoolean > 0) {
      log.warn("AuthZEN PDP returned {} non-boolean decision(s), treated as deny: requestId={}, items={}",
          nonBoolean, call.requestId(), call.items());
    }
    return Collections.unmodifiableList(decisions);
  }

  private static AuthZenPdpException failure(Call call, Throwable error) {
    WebClientResponseException responseError = error instanceof WebClientResponseException wre ? wre : null;
    Object status = responseError != null ? responseError.getStatusCode().value() : "n/a";
    // an unreadable body is wrapped by the web client; the interesting reason is the wrapped one
    Throwable reason = error instanceof WebClientException && error.getCause() != null ? error.getCause() : error;
    return failure(call, status, reason.getClass().getSimpleName(), error);
  }

  private static AuthZenPdpException failure(Call call, Object status, String reason, Throwable cause) {
    // class names only: exception messages may echo parts of the exchange
    log.warn("AuthZEN PDP call failed: requestId={}, items={}, status={}, durationMs={}, reason={}",
        call.requestId(), call.items(), status, call.durationMs(), reason);
    return new AuthZenPdpException(cause);
  }

  private static List<Boolean> flatten(List<List<Boolean>> chunks) {
    List<Boolean> all = new ArrayList<>();
    chunks.forEach(all::addAll);
    return Collections.unmodifiableList(all);
  }

  private static WebClient buildWebClient(AuthZenProperties props) {
    // No Netty response timeout: the Reactor timeout of each call bounds the whole exchange (token fetch included) and
    // cancels it; a second, equal timer in Netty would only fail the already cancelled exchange (dropped-error noise).
    WebClientConfigurator configurator = new WebClientConfigurator()
        .configureSsl(props.getTruststore(), props.getKeystore())
        .configureBufferSize(DataSize.ofMegabytes(1));
    // order matters: configureOAuth captures the http client as configured so far (TLS) for token requests
    if (hasOauthCredentials(props.getOauth2())) {
      configurator.configureOAuth(props.getOauth2());
    }
    return configurator.build()
        .mutate()
        .defaultHeaders(headers -> props.getHeaders().forEach(headers::add))
        .build();
  }

  private static boolean hasOauthCredentials(@Nullable ClustersProperties.OauthConfig oauth) {
    return oauth != null
        && StringUtils.hasText(oauth.getTokenUrl())
        && StringUtils.hasText(oauth.getClientId())
        && StringUtils.hasText(oauth.getClientSecret());
  }

  private static URI endpoint(String baseUrl, String path) {
    int end = baseUrl.length();
    while (end > 0 && baseUrl.charAt(end - 1) == '/') {
      end--;
    }
    return URI.create(baseUrl.substring(0, end) + path);
  }

  /**
   * One HTTP exchange with the PDP, for correlation in logs.
   */
  private record Call(String requestId, int items, long startedAtNanos) {
    long durationMs() {
      return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAtNanos);
    }
  }
}
