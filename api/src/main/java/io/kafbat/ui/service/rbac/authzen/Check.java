package io.kafbat.ui.service.rbac.authzen;

/**
 * One question for the PDP: may the subject perform {@code action} on {@code resource}.
 */
public record Check(AuthZenModel.Resource resource, AuthZenModel.Action action) {
}
