package io.kafbat.ui.service.rbac.authzen;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * Matches when {@code rbac.authzen.enabled} is true the way Spring binds booleans ({@code true}, {@code yes},
 * {@code on} or {@code 1}, in any case), so this condition and {@link AuthZenProperties#isEnabled()} never disagree.
 * A value that is not a boolean fails the startup instead of leaving AuthZEN silently off.
 */
class AuthZenEnabledCondition extends SpringBootCondition {

  static final String PROPERTY = "rbac.authzen.enabled";

  @Override
  public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
    boolean enabled = Binder.get(context.getEnvironment()).bind(PROPERTY, Boolean.class).orElse(false);
    return enabled
        ? ConditionOutcome.match(PROPERTY + " is true")
        : ConditionOutcome.noMatch(PROPERTY + " is not true");
  }
}
