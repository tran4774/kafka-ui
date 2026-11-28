package io.kafbat.ui.service.rbac.authzen;

/**
 * Cache key of one PDP decision. The whole subject is part of the key, so a change in subject id or claims never
 * reuses another subject's decision. The check is kept as is, so asking the PDP needs no new {@link Check}.
 */
public record DecisionKey(AuthZenModel.Subject subject, Check check) {
}
