package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentCaptor.captor;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.permission.TopicAction;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiPredicate;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.stubbing.Answer;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import reactor.core.Disposable;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.test.StepVerifier;

class AuthZenAccessEvaluatorTest {

  private static final Duration TTL = Duration.ofSeconds(30);
  private static final Duration WAIT = Duration.ofSeconds(5);

  private final AuthZenClient client = mock(AuthZenClient.class);
  private final AtomicLong nanos = new AtomicLong();

  private AuthZenAccessEvaluator evaluator(boolean cacheEnabled) {
    return evaluator(cacheEnabled, new AuthZenProperties().getTimeout());
  }

  private AuthZenAccessEvaluator evaluator(boolean cacheEnabled, Duration timeout) {
    AuthZenProperties props = new AuthZenProperties();
    props.getCache().setEnabled(cacheEnabled);
    props.getCache().setTtl(TTL);
    props.setTimeout(timeout);
    return new AuthZenAccessEvaluator(
        props,
        client,
        new AuthZenRequestMapper(ResourceIdTemplate.parse("{cluster}/{name}")),
        new AuthZenSubjectResolver(props.getSubject(), "oauth2"),
        nanos::get);
  }

  private static AccessContext topic(String name, TopicAction... actions) {
    return AccessContext.builder().cluster("local").topicActions(name, actions).build();
  }

  private static <T> Mono<T> as(String user, Mono<T> mono) {
    return mono.contextWrite(ReactiveSecurityContextHolder.withAuthentication(
        UsernamePasswordAuthenticationToken.authenticated(user, null, List.of())));
  }

  private static <T> Mono<T> asAlice(Mono<T> mono) {
    return as("alice", mono);
  }

  private static Answer<Mono<List<Boolean>>> decisions(BiPredicate<AuthZenModel.Subject, Check> permit) {
    return invocation -> {
      AuthZenModel.Subject subject = invocation.getArgument(0);
      List<Check> checks = invocation.getArgument(1);
      return Mono.just(checks.stream().map(check -> permit.test(subject, check)).toList());
    };
  }

  private void permitAll() {
    when(client.evaluate(any(), anyList())).thenAnswer(decisions((subject, check) -> true));
  }

  private static String nameOf(Check check) {
    return (String) check.resource().properties().get("name");
  }

  @ParameterizedTest(name = "cache enabled: {0}")
  @ValueSource(booleans = {true, false})
  @DisplayName("EVA-15: the whole decision load is bounded by the timeout, and a timed out load is not cached")
  void shouldFailWhenTheLoadExceedsTheTimeout(boolean cacheEnabled) {
    // the client's own per-call timeout is mocked away: only the evaluator bounds this load
    when(client.evaluate(any(), anyList()))
        .thenReturn(Mono.never())
        .thenAnswer(decisions((subject, check) -> true));
    AuthZenAccessEvaluator evaluator = evaluator(cacheEnabled, Duration.ofMillis(200));

    StepVerifier.create(asAlice(evaluator.isAccessible(topic("t1", TopicAction.VIEW))))
        .expectError(AuthZenPdpException.class)
        .verify(WAIT);
    StepVerifier.create(asAlice(evaluator.isAccessible(topic("t1", TopicAction.VIEW))))
        .expectNext(true)
        .verifyComplete();
    verify(client, times(2)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-01")
  void shouldAndAllChecks() {
    when(client.evaluate(any(), anyList()))
        .thenAnswer(decisions((subject, check) -> !"edit".equals(check.action().name())));
    AuthZenAccessEvaluator evaluator = evaluator(true);

    // cluster:view and topic:view are permitted
    StepVerifier.create(asAlice(evaluator.isAccessible(topic("t1", TopicAction.VIEW))))
        .expectNext(true)
        .verifyComplete();
    // topic:edit is denied, so the whole context is denied although the other checks are permitted
    StepVerifier.create(asAlice(evaluator.isAccessible(topic("t1", TopicAction.VIEW, TopicAction.EDIT))))
        .expectNext(false)
        .verifyComplete();
  }

  @Test
  @DisplayName("EVA-02")
  void shouldDenyEmptyContext() {
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext empty = AccessContext.builder().build();

    StepVerifier.create(asAlice(evaluator.isAccessible(empty)))
        .expectNext(false)
        .verifyComplete();
    StepVerifier.create(asAlice(evaluator.filter(List.of("a", "b"), item -> empty)))
        .expectNext(List.of())
        .verifyComplete();
    verifyNoInteractions(client);
  }

  @Test
  @DisplayName("EVA-02")
  void shouldDenyOnlyItemsWithoutChecks() {
    permitAll();
    AccessContext empty = AccessContext.builder().build();

    StepVerifier.create(asAlice(evaluator(true).filter(
            List.of("none", "t1"), item -> "none".equals(item) ? empty : topic(item, TopicAction.VIEW))))
        .expectNext(List.of("t1"))
        .verifyComplete();
  }

  @Test
  @DisplayName("EVA-03")
  void shouldDenyWithoutSubject() {
    AuthZenAccessEvaluator evaluator = evaluator(true);

    StepVerifier.create(evaluator.isAccessible(topic("t1", TopicAction.VIEW)))
        .expectNext(false)
        .verifyComplete();
    StepVerifier.create(evaluator.filter(List.of("t1"), item -> topic(item, TopicAction.VIEW)))
        .expectNext(List.of())
        .verifyComplete();
    verifyNoInteractions(client);
  }

  @Test
  void shouldReturnEmptyForEmptyItemsWithoutResolvingSubject() {
    AuthZenAccessEvaluator evaluator = evaluator(true);

    StepVerifier.create(evaluator.filter(List.<String>of(), item -> topic(item, TopicAction.VIEW)))
        .expectNext(List.of())
        .verifyComplete();
    verifyNoInteractions(client);
  }

  @Test
  @DisplayName("EVA-04")
  void shouldDeduplicateChecks() {
    permitAll();
    List<String> topics = IntStream.range(0, 100).mapToObj(i -> "t" + i).toList();

    StepVerifier.create(asAlice(evaluator(true).filter(topics, name -> topic(name, TopicAction.VIEW))))
        .assertNext(permitted -> assertThat(permitted).containsExactlyElementsOf(topics))
        .verifyComplete();

    ArgumentCaptor<List<Check>> checks = captor();
    verify(client, times(1)).evaluate(any(), checks.capture());
    // 1 cluster check + 100 topic checks, not 200
    assertThat(checks.getValue()).hasSize(101).doesNotHaveDuplicates();
    assertThat(checks.getValue().stream().filter(check -> "cluster".equals(check.resource().type()))).hasSize(1);
  }

  @Test
  @DisplayName("EVA-04")
  void shouldDeduplicateChecksWithoutCache() {
    permitAll();
    List<String> topics = IntStream.range(0, 100).mapToObj(i -> "t" + i).toList();

    StepVerifier.create(asAlice(evaluator(false).filter(topics, name -> topic(name, TopicAction.VIEW))))
        .assertNext(permitted -> assertThat(permitted).hasSize(100))
        .verifyComplete();

    ArgumentCaptor<List<Check>> checks = captor();
    verify(client, times(1)).evaluate(any(), checks.capture());
    assertThat(checks.getValue()).hasSize(101).doesNotHaveDuplicates();
  }

  @Test
  @DisplayName("EVA-05")
  void shouldPreserveOrder() {
    when(client.evaluate(any(), anyList()))
        .thenAnswer(decisions((subject, check) -> !"t2".equals(nameOf(check))));

    StepVerifier.create(asAlice(evaluator(true).filter(
            List.of("t3", "t1", "t2"), name -> topic(name, TopicAction.VIEW))))
        .expectNext(List.of("t3", "t1"))
        .verifyComplete();
  }

  @Test
  @DisplayName("EVA-06")
  void shouldServeFromCache() {
    permitAll();
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    StepVerifier.create(asAlice(evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();
    StepVerifier.create(asAlice(evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();

    verify(client, times(1)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-07")
  void shouldIsolateSubjects() {
    when(client.evaluate(any(), anyList()))
        .thenAnswer(decisions((subject, check) -> "alice".equals(subject.id())));
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    StepVerifier.create(as("alice", evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();
    StepVerifier.create(as("bob", evaluator.isAccessible(ctx))).expectNext(false).verifyComplete();

    ArgumentCaptor<AuthZenModel.Subject> subjects = captor();
    verify(client, times(2)).evaluate(subjects.capture(), anyList());
    assertThat(subjects.getAllValues()).extracting(AuthZenModel.Subject::id).containsExactly("alice", "bob");
  }

  @Test
  @DisplayName("EVA-08")
  void shouldNotCacheErrors() {
    when(client.evaluate(any(), anyList()))
        .thenReturn(Mono.error(new AuthZenPdpException()))
        .thenAnswer(decisions((subject, check) -> true));
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    StepVerifier.create(asAlice(evaluator.isAccessible(ctx)))
        .expectError(AuthZenPdpException.class)
        .verify(WAIT);
    StepVerifier.create(asAlice(evaluator.isAccessible(ctx)))
        .expectNext(true)
        .verifyComplete();

    verify(client, times(2)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-09")
  void shouldFailOnMissingKey() {
    // answers one decision less than asked: the PDP client contract is broken, the missing key must not read as deny
    when(client.evaluate(any(), anyList()))
        .thenAnswer(invocation -> {
          List<Check> checks = invocation.getArgument(1);
          return Mono.just(checks.subList(0, checks.size() - 1).stream().map(check -> true).toList());
        })
        .thenAnswer(decisions((subject, check) -> true));
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    StepVerifier.create(asAlice(evaluator.isAccessible(ctx)))
        .expectError(AuthZenPdpException.class)
        .verify(WAIT);
    // nothing was cached for the missing key: the next call asks again and sees the real decision
    StepVerifier.create(asAlice(evaluator.isAccessible(ctx)))
        .expectNext(true)
        .verifyComplete();
    verify(client, times(2)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-09")
  void shouldFailOnMissingKeyWithoutCache() {
    when(client.evaluate(any(), anyList())).thenReturn(Mono.just(List.of(true)));

    StepVerifier.create(asAlice(evaluator(false).isAccessible(topic("t1", TopicAction.VIEW))))
        .expectError(AuthZenPdpException.class)
        .verify(WAIT);
  }

  @Test
  @DisplayName("EVA-10")
  void shouldCoalesceConcurrentLoads() {
    Sinks.One<List<Boolean>> load = Sinks.one();
    when(client.evaluate(any(), anyList())).thenReturn(load.asMono());
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    // zip subscribes both while the load is still pending
    StepVerifier.create(Mono.zip(asAlice(evaluator.isAccessible(ctx)), asAlice(evaluator.isAccessible(ctx))))
        .then(() -> load.tryEmitValue(List.of(true, true)))
        .assertNext(both -> assertThat(both.toList()).containsExactly(true, true))
        .verifyComplete();

    verify(client, times(1)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-11")
  void shouldNotPropagateCancellation() {
    Sinks.One<List<Boolean>> load = Sinks.one();
    AtomicInteger cancelledLoads = new AtomicInteger();
    when(client.evaluate(any(), anyList())).thenReturn(load.asMono().doOnCancel(cancelledLoads::incrementAndGet));
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    // A starts the load, B joins it, then A goes away before the PDP answers
    Disposable subscriberA = asAlice(evaluator.isAccessible(ctx)).subscribe();
    StepVerifier.create(asAlice(evaluator.isAccessible(ctx)))
        .then(() -> {
          subscriberA.dispose();
          assertThat(cancelledLoads).hasValue(0);
          load.tryEmitValue(List.of(true, true));
        })
        .expectNext(true)
        .verifyComplete();

    verify(client, times(1)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-12")
  void shouldBypassCacheWhenDisabled() {
    permitAll();
    AuthZenAccessEvaluator evaluator = evaluator(false);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    StepVerifier.create(asAlice(evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();
    StepVerifier.create(asAlice(evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();

    verify(client, times(2)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-13")
  void shouldRefetchAfterTtl() {
    permitAll();
    AuthZenAccessEvaluator evaluator = evaluator(true);
    AccessContext ctx = topic("t1", TopicAction.VIEW);

    StepVerifier.create(asAlice(evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();
    nanos.addAndGet(TTL.minusSeconds(1).toNanos());
    StepVerifier.create(asAlice(evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();
    verify(client, times(1)).evaluate(any(), anyList());

    nanos.addAndGet(Duration.ofSeconds(2).toNanos());
    StepVerifier.create(asAlice(evaluator.isAccessible(ctx))).expectNext(true).verifyComplete();
    verify(client, times(2)).evaluate(any(), anyList());
  }

  @Test
  @DisplayName("EVA-14")
  void shouldErrorFilterOnPdpFailure() {
    when(client.evaluate(any(), anyList())).thenReturn(Mono.error(new AuthZenPdpException()));

    StepVerifier.create(asAlice(evaluator(true).filter(List.of("t1"), name -> topic(name, TopicAction.VIEW))))
        .expectError(AuthZenPdpException.class)
        .verify(WAIT);
    StepVerifier.create(asAlice(evaluator(false).filter(List.of("t1"), name -> topic(name, TopicAction.VIEW))))
        .expectError(AuthZenPdpException.class)
        .verify(WAIT);
  }

  @Test
  @DisplayName("EVA-14")
  void shouldTreatUnexpectedClientFailureAsPdpFailure() {
    IllegalStateException failure = new IllegalStateException("boom");
    when(client.evaluate(any(), anyList())).thenReturn(Mono.error(failure));

    StepVerifier.create(asAlice(evaluator(true).isAccessible(topic("t1", TopicAction.VIEW))))
        .expectErrorSatisfies(error -> assertThat(error)
            .isInstanceOf(AuthZenPdpException.class)
            .hasMessage("Authorization service unavailable")
            .hasCause(failure))
        .verify(WAIT);
  }
}
