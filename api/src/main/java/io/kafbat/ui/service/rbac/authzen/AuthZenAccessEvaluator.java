package io.kafbat.ui.service.rbac.authzen;

import com.github.benmanes.caffeine.cache.AsyncCache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import io.kafbat.ui.model.rbac.AccessContext;
import jakarta.annotation.Nullable;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.function.Function;
import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Flux;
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
      return Mono.just(List.of());
    }
    return subjectResolver.resolve()
        .flatMap(subject -> filterFor(subject, items, toContext))
        .defaultIfEmpty(List.of());
  }

  private <T> Mono<List<T>> filterFor(AuthZenModel.Subject subject, List<T> items,
                                      Function<T, AccessContext> toContext) {
    List<List<DecisionKey>> keysPerItem = new ArrayList<>(items.size());
    Set<DecisionKey> distinctKeys = new LinkedHashSet<>();
    for (T item : items) {
      List<DecisionKey> keys = mapper.toChecks(toContext.apply(item)).stream()
          .map(check -> DecisionKey.of(subject, check))
          .toList();
      keysPerItem.add(keys);
      distinctKeys.addAll(keys);
    }
    log.debug("AuthZEN evaluation: items={}, distinctChecks={}", items.size(), distinctKeys.size());
    if (distinctKeys.isEmpty()) {
      return Mono.just(List.of());
    }
    return decide(distinctKeys).map(decisions -> permitted(items, keysPerItem, decisions));
  }

  /**
   * One decision for each of the keys; errors with {@link AuthZenPdpException} when any is unavailable.
   */
  private Mono<Map<DecisionKey, Boolean>> decide(Set<DecisionKey> keys) {
    Mono<Map<DecisionKey, Boolean>> decisions = cache == null
        ? load(keys)
        // suppressCancel: a subscriber that goes away must not cancel a load other subscribers are waiting for
        : Mono.fromFuture(() -> cache.getAll(keys, (missing, executor) -> load(missing).toFuture()), true);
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
   * Asks the PDP for the keys. The subject comes from the keys, never from the reactive context: the load can be
   * shared between subscribers (and run on another thread) through the cache. The timeout bounds the whole load, not
   * only each PDP call: a large list takes several batched calls.
   */
  private Mono<Map<DecisionKey, Boolean>> load(Collection<? extends DecisionKey> keys) {
    Map<AuthZenModel.Subject, List<DecisionKey>> keysBySubject = new LinkedHashMap<>();
    keys.forEach(key -> keysBySubject.computeIfAbsent(key.subject(), subject -> new ArrayList<>()).add(key));
    return Flux.fromIterable(keysBySubject.entrySet())
        .concatMap(entry -> evaluate(entry.getKey(), entry.getValue()))
        .<Map<DecisionKey, Boolean>>collect(HashMap::new, Map::putAll)
        .timeout(timeout);
  }

  private Mono<Map<DecisionKey, Boolean>> evaluate(AuthZenModel.Subject subject, List<DecisionKey> keys) {
    List<Check> checks = keys.stream().map(DecisionKey::check).toList();
    return client.evaluate(subject, checks).map(results -> {
      Map<DecisionKey, Boolean> decisions = new HashMap<>();
      for (int i = 0; i < Math.min(keys.size(), results.size()); i++) {
        Boolean decision = results.get(i);
        if (decision != null) {
          decisions.put(keys.get(i), decision);
        }
      }
      return decisions;
    });
  }

  /**
   * An item is permitted when it has at least one check and all of its checks are permitted.
   */
  private static <T> List<T> permitted(List<T> items, List<List<DecisionKey>> keysPerItem,
                                       Map<DecisionKey, Boolean> decisions) {
    List<T> permitted = new ArrayList<>();
    for (int i = 0; i < items.size(); i++) {
      List<DecisionKey> keys = keysPerItem.get(i);
      if (!keys.isEmpty() && keys.stream().allMatch(key -> Boolean.TRUE.equals(decisions.get(key)))) {
        permitted.add(items.get(i));
      }
    }
    return permitted;
  }

  private static AuthZenPdpException asPdpFailure(Throwable error) {
    Throwable cause = error instanceof CompletionException && error.getCause() != null ? error.getCause() : error;
    return cause instanceof AuthZenPdpException pdpFailure ? pdpFailure : new AuthZenPdpException(cause);
  }
}
