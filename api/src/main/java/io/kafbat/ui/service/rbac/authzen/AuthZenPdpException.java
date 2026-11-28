package io.kafbat.ui.service.rbac.authzen;

import org.springframework.security.access.AccessDeniedException;

/**
 * The PDP could not give a decision (unreachable, timeout, error status, malformed response). The message is fixed so
 * that nothing about the PDP leaks to API clients; the root cause is kept for logging.
 */
public class AuthZenPdpException extends AccessDeniedException {

  private static final String MESSAGE = "Authorization service unavailable";

  public AuthZenPdpException() {
    super(MESSAGE);
  }

  public AuthZenPdpException(Throwable cause) {
    super(MESSAGE, cause);
  }
}
