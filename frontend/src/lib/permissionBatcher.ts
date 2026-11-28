import { PermissionCheck, ResourceType } from 'generated-sources';
import { authApiClient } from 'lib/api';
import { showServerError } from 'lib/errorHandling';

interface PermissionBatcherOptions {
  // how long checks are collected before they are sent together
  windowMs: number;
  // the most checks sent in one POST (the server accepts up to 200)
  maxBatchSize: number;
  // how long checks fail without a request after a failed POST
  suspendMs: number;
}

const DEFAULT_OPTIONS: PermissionBatcherOptions = {
  windowMs: 10,
  maxBatchSize: 200,
  suspendMs: 5000,
};

/**
 * Rejection reason of checks made while the batcher is suspended
 * after a failed POST.
 */
export class PermissionsUnavailableError extends Error {
  constructor() {
    super('Permission checks are suspended after a failed request');
    this.name = 'PermissionsUnavailableError';
  }
}

// the server ignores the value of these resources: their checks never use a name
const RESOURCES_WITHOUT_VALUE: ReadonlySet<ResourceType> = new Set([
  ResourceType.KSQL,
  ResourceType.CLUSTERCONFIG,
  ResourceType.APPLICATIONCONFIG,
  ResourceType.ACL,
  ResourceType.AUDIT,
  ResourceType.CLIENT_QUOTAS,
]);

const isBlank = (text?: string) => !text || text.trim() === '';

/**
 * Drops what the server ignores, so that equivalent checks share one key:
 * the value of resources without names, the cluster of APPLICATIONCONFIG,
 * and a blank value or cluster name.
 */
export function normalizePermissionCheck({
  clusterName,
  resource,
  action,
  value,
}: PermissionCheck): PermissionCheck {
  const check: PermissionCheck = { resource, action };
  if (resource !== ResourceType.APPLICATIONCONFIG && !isBlank(clusterName)) {
    check.clusterName = clusterName;
  }
  if (!RESOURCES_WITHOUT_VALUE.has(resource) && !isBlank(value)) {
    check.value = value;
  }
  return check;
}

const keyOf = ({ clusterName, resource, action, value }: PermissionCheck) =>
  JSON.stringify([clusterName ?? '', resource, action, value ?? '']);

/** Stable key of the normalized check. */
export function permissionCheckKey(check: PermissionCheck): string {
  return keyOf(normalizePermissionCheck(check));
}

interface Waiter {
  resolve: (allowed: boolean) => void;
  reject: (reason: unknown) => void;
}

interface QueuedCheck {
  check: PermissionCheck;
  waiters: Waiter[];
}

let options = DEFAULT_OPTIONS;
let queue = new Map<string, QueuedCheck>();
let flushTimer: ReturnType<typeof setTimeout> | undefined;
let suspendedUntil = 0;
// set by the failed POST whose error is shown, cleared by a successful POST:
// one error per outage, however many POSTs fail in it
let errorShown = false;
// bumped on reset, so that a request sent before a reset cannot suspend,
// show its error or end an outage after it
let generation = 0;

const isSuspended = () => Date.now() < suspendedUntil;

const rejectAll = (queued: QueuedCheck[], reason: unknown) =>
  queued.forEach(({ waiters }) =>
    waiters.forEach(({ reject }) => reject(reason))
  );

async function send(chunk: QueuedCheck[]) {
  const sentIn = generation;
  let decisions: unknown[];
  try {
    const response = await authApiClient.evaluatePermissions({
      permissionEvaluationRequest: { checks: chunk.map(({ check }) => check) },
    });
    decisions = Array.isArray(response?.decisions) ? response.decisions : [];
  } catch (error) {
    if (sentIn === generation) {
      suspendedUntil = Date.now() + options.suspendMs;
      if (!errorShown) {
        errorShown = true;
        showServerError(error as unknown as Response);
      }
    }
    rejectAll(chunk, error);
    return;
  }
  if (sentIn === generation) {
    errorShown = false;
  }
  chunk.forEach(({ waiters }, index) => {
    const allowed = decisions[index] === true;
    waiters.forEach(({ resolve }) => resolve(allowed));
  });
}

function flush() {
  flushTimer = undefined;
  const queued = Array.from(queue.values());
  queue = new Map();
  if (isSuspended()) {
    rejectAll(queued, new PermissionsUnavailableError());
    return;
  }
  const size = Math.max(1, options.maxBatchSize);
  for (let start = 0; start < queued.length; start += size) {
    send(queued.slice(start, start + size));
  }
}

/**
 * Resolves with the decision of the check. Checks made within one window are
 * sent together, identical ones only once. Rejects with the error of a failed
 * POST, or with PermissionsUnavailableError while the batcher is suspended.
 */
export function loadPermission(check: PermissionCheck): Promise<boolean> {
  if (isSuspended()) {
    return Promise.reject(new PermissionsUnavailableError());
  }
  const normalized = normalizePermissionCheck(check);
  const key = keyOf(normalized);
  return new Promise<boolean>((resolve, reject) => {
    const queued = queue.get(key);
    if (queued) {
      queued.waiters.push({ resolve, reject });
    } else {
      queue.set(key, { check: normalized, waiters: [{ resolve, reject }] });
    }
    if (flushTimer === undefined) {
      flushTimer = setTimeout(flush, options.windowMs);
    }
  });
}

/**
 * For tests: drops the queued checks (their promises never settle), the
 * pending flush, the suspension and the outage (the next failed POST shows its
 * error again), and applies the defaults with overrides.
 */
export function resetPermissionBatcher(
  overrides: Partial<PermissionBatcherOptions> = {}
) {
  clearTimeout(flushTimer);
  flushTimer = undefined;
  queue = new Map();
  suspendedUntil = 0;
  errorShown = false;
  generation += 1;
  options = { ...DEFAULT_OPTIONS, ...overrides };
}
