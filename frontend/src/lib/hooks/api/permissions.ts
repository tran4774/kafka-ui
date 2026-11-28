import { Query, useQueries } from '@tanstack/react-query';
import { PermissionCheck } from 'generated-sources';
import {
  loadPermission,
  normalizePermissionCheck,
  permissionCheckKey,
} from 'lib/permissionBatcher';

// a decision is reused for 30 s and asked again on the next mount after that:
// a stale query does not refetch by itself
const PERMISSION_STALE_TIME = 30_000;

// a failed check is asked again after 15 s, until it is answered; longer than
// the 5 s the batcher suspends checks after a failed POST, so that the retry
// reaches the server
const PERMISSION_RETRY_INTERVAL = 15_000;

export const permissionKeys = {
  all: ['permission'] as const,
  check: (check: PermissionCheck) => {
    const { clusterName, resource, action, value } =
      normalizePermissionCheck(check);
    return [
      ...permissionKeys.all,
      clusterName ?? '',
      resource,
      action,
      value ?? '',
    ] as const;
  },
};

// one check per key: duplicate keys in one useQueries call are not supported
const uniqueChecks = (checks: PermissionCheck[]) => {
  const byKey = new Map<string, PermissionCheck>();
  checks.forEach((check) => {
    const key = permissionCheckKey(check);
    if (!byKey.has(key)) byKey.set(key, normalizePermissionCheck(check));
  });
  return Array.from(byKey.values());
};

/**
 * Asks the server whether every check is allowed, in batches shared with the
 * other checks of the page. It fails closed: while loading, after an error
 * (even with a decision cached before) and without checks the answer is false.
 * A failed check is asked again every 15 s and the answer follows once it is
 * decided; a decision is never asked again by itself.
 * An inactive hook makes no query and no request at all.
 */
export function usePermissionChecks(
  checks: PermissionCheck[],
  active: boolean
): boolean {
  const results = useQueries({
    queries: active
      ? uniqueChecks(checks).map((check) => ({
          queryKey: permissionKeys.check(check),
          queryFn: () => loadPermission(check),
          staleTime: PERMISSION_STALE_TIME,
          retry: false,
          // only a failed check is polled; the retries that are due together
          // are sent in one POST by the batcher
          refetchInterval: (query: Query) =>
            query.state.status === 'error' ? PERMISSION_RETRY_INTERVAL : false,
          refetchOnWindowFocus: false,
          // the batcher shows the error of failed requests, once per outage
          meta: { silent: true },
        }))
      : [],
  });

  return (
    active &&
    results.length > 0 &&
    results.every(({ status, data }) => status === 'success' && data === true)
  );
}
