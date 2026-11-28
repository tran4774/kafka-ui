package io.kafbat.ui.service.rbac.authzen;

import com.github.benmanes.caffeine.cache.AsyncCache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import io.kafbat.ui.model.rbac.AccessContext;
import jakarta.annotation.Nullable;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.function.Function;
import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

/**
 * Decides access with the PDP: the subject of the current request may do something when every AuthZEN check derived
 * from the {@link AccessContext} is permitted.
 *
 * <p>Decisions are cached per {@link DecisionKey} (subject, resource, action) for a short time. A list is filtered
 * with one distinct-check lookup for all of its items, so a cache miss costs a few batched PDP calls, not one per item.
 * The evaluator fails closed: no subject, no checks or an absent decision never permit, and a PDP failure is an
 * {@link AuthZenPdpException}, never an empty (or partial) result.
 */
@Slf4j
public class AuthZenAccessEvaluator {

  private final AuthZenClient client;
  private final AuthZenRequestMapper mapper;
  private final AuthZenSubjectResolver subjectResolver;
  private final Duration timeout;
  @Nullable
  private final AsyncCache<DecisionKey, Boolean> cache;

  public AuthZenAccessEvaluator(AuthZenProperties props, AuthZenClient client, AuthZenRequestMapper mapper,
                                AuthZenSubjectResolver subjectResolver) {
    this(props, client, mapper, subjectResolver, Ticker.systemTicker());
  }

  AuthZenAccessEvaluator(AuthZenProperties props, AuthZenClient client, AuthZenRequestMapper mapper,
                         AuthZenSubjectResolver subjectResolver, Ticker ticker) {
    this.client = client;
    this.mapper = mapper;
    this.subjectResolver = subjectResolver;
    this.timeout = props.getTimeout();
    AuthZenProperties.Cache cacheProps = props.getCache();
    if (cacheProps.isEnabled()) {
      AsyncCache<DecisionKey, Boolean> decisions = Caffeine.newBuilder()
          .expireAfterWrite(cacheProps.getTtl())
          .maximumSize(cacheProps.getMaxSize())
          .ticker(ticker)
          .buildAsync();
      this.cache = decisions;
    } else {
      this.cache = null;
    }
  }

  /**
   * Whether the subject of the current request may do everything the context asks for.
   *
   * @return false without a subject or when the context yields no checks; errors with {@link AuthZenPdpException}
   *     when the PDP gives no decision
   */
  public Mono<Boolean> isAccessible(AccessContext ctx) {
    return filter(List.of(ctx), Function.identity()).map(permitted -> !permitted.isEmpty());
  }

  /**
   * Keeps the items the subject of the current request may access, in their original order.
   *
   * @return an empty list without a subject; errors with {@link AuthZenPdpException} when the PDP gives no decision
   *     (never a partial list)
   */
  public <T> Mono<List<T>> filter(List<T> items, Function<T, AccessContext> toContext) {
    if (items.isEmpty()) {
      return Mono.just(Collections.emptyList());
    }
    return subjectResolver.resolve()
        .flatMap(subject -> filterFor(subject, items, toContext))
        .defaultIfEmpty(Collections.emptyList());
  }

  private <T> Mono<List<T>> filterFor(AuthZenModel.Subject subject, List<T> items,
                                      Function<T, AccessContext> toContext) {
    List<List<DecisionKey>> keysPerItem = new ArrayList<>(items.size());
    Set<DecisionKey> distinctKeys = new LinkedHashSet<>();
    for (T item : items) {
      List<Check> checks = mapper.toChecks(toContext.apply(item));
      List<DecisionKey> keys = new ArrayList<>(checks.size());
      for (Check check : checks) {
        DecisionKey key = new DecisionKey(subject, check);
        keys.add(key);
        distinctKeys.add(key);
      }
      keysPerItem.add(keys);
    }
    log.debug("AuthZEN evaluation: items={}, distinctChecks={}", items.size(), distinctKeys.size());
    if (distinctKeys.isEmpty()) {
      return Mono.just(Collections.emptyList());
    }
    return decide(subject, distinctKeys).map(decisions -> permitted(items, keysPerItem, decisions));
  }

  /**
   * One decision for each of the keys of the subject; errors with {@link AuthZenPdpException} when any is
   * unavailable.
   */
  private Mono<Map<DecisionKey, Boolean>> decide(AuthZenModel.Subject subject, Set<DecisionKey> keys) {
    Mono<Map<DecisionKey, Boolean>> decisions = cache == null
        ? load(subject, keys)
        // suppressCancel: a subscriber that goes away must not cancel a load other subscribers are waiting for
        : Mono.fromFuture(() -> cache.getAll(keys, (missing, executor) -> load(subject, missing).toFuture()), true);
    return decisions
        .onErrorMap(AuthZenAccessEvaluator::asPdpFailure)
        .flatMap(loaded -> {
          // the cache drops the keys a loader omits, so a missing decision is only visible here
          long missing = keys.stream().filter(key -> !loaded.containsKey(key)).count();
          if (missing == 0) {
            return Mono.just(loaded);
          }
          log.warn("AuthZEN PDP gave no decision for {} of {} checks", missing, keys.size());
          return Mono.error(new AuthZenPdpException(
              new IllegalStateException("No decision for " + missing + " of " + keys.size() + " checks")));
        });
  }

  /**
   * Asks the PDP for the keys, which all hold the given subject. The load can be shared between subscribers (and run
   * on another thread) through the cache, so it never reads the reactive context. The timeout bounds the whole load,
   * not only each PDP call: a large list takes several batched calls.
   */
  private Mono<Map<DecisionKey, Boolean>> load(AuthZenModel.Subject subject, Collection<? extends DecisionKey> keys) {
    // one pass fixes the order the decisions come back in
    List<DecisionKey> ordered = new ArrayList<>(keys.size());
    List<Check> checks = new ArrayList<>(keys.size());
    for (DecisionKey key : keys) {
      ordered.add(key);
      checks.add(key.check());
    }
    return client.evaluate(subject, checks)
        .map(results -> byKey(ordered, results))
        .timeout(timeout);
  }

  private static Map<DecisionKey, Boolean> byKey(List<DecisionKey> keys, List<Boolean> results) {
    int size = Math.min(keys.size(), results.size());
    Map<DecisionKey, Boolean> decisions = HashMap.newHashMap(keys.size());
    for (int i = 0; i < size; i++) {
      Boolean decision = results.get(i);
      if (decision != null) {
        decisions.put(keys.get(i), decision);
      }
    }
    return decisions;
  }

  /**
   * The items whose checks are all permitted, in their original order. An item without checks is not permitted.
   */
  private static <T> List<T> permitted(List<T> items, List<List<DecisionKey>> keysPerItem,
                                       Map<DecisionKey, Boolean> decisions) {
    List<T> permitted = new ArrayList<>(items.size());
    for (int i = 0; i < items.size(); i++) {
      if (allPermitted(keysPerItem.get(i), decisions)) {
        permitted.add(items.get(i));
      }
    }
    return Collections.unmodifiableList(permitted);
  }

  private static boolean allPermitted(List<DecisionKey> keys, Map<DecisionKey, Boolean> decisions) {
    for (DecisionKey key : keys) {
      if (!Boolean.TRUE.equals(decisions.get(key))) {
        return false;
      }
    }
    return !keys.isEmpty();
  }

  private static AuthZenPdpException asPdpFailure(Throwable error) {
    Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
    return cause instanceof AuthZenPdpException pdpFailure ? pdpFailure : new AuthZenPdpException(cause);
  }
}
