package io.kafbat.ui.service.rbac.authzen;

/**
 * Cache key of one PDP decision. The whole subject is part of the key, so a change in subject id or claims never
 * reuses another subject's decision.
 */
public record DecisionKey(AuthZenModel.Subject subject, AuthZenModel.Resource resource, AuthZenModel.Action action) {

  public static DecisionKey of(AuthZenModel.Subject subject, Check check) {
    return new DecisionKey(subject, check.resource(), check.action());
  }

  public Check check() {
    return new Check(resource, action);
  }
}
  