import fetchMock from 'fetch-mock';
import { waitFor } from '@testing-library/react';
import {
  Action,
  PermissionCheck,
  PermissionEvaluationRequest,
  ResourceType,
} from 'generated-sources';
import { showServerError } from 'lib/errorHandling';
import {
  loadPermission,
  normalizePermissionCheck,
  permissionCheckKey,
  PermissionsUnavailableError,
  resetPermissionBatcher,
} from 'lib/permissionBatcher';

jest.mock('lib/errorHandling', () => ({
  ...jest.requireActual('lib/errorHandling'),
  showServerError: jest.fn(),
}));

const evaluationsPath = '/api/authorization/evaluations';
const clusterName = 'local';
const SUSPEND_MS = 100;

const topicCheck = (value: string, action = Action.VIEW): PermissionCheck => ({
  clusterName,
  resource: ResourceType.TOPIC,
  action,
  value,
});

// stands in for the PDP: VIEW is allowed on topics named "public-*" only
const decide = ({ action, value }: PermissionCheck) =>
  action === Action.VIEW && !!value?.startsWith('public-');

const requestBody = (opts: RequestInit | Request) =>
  JSON.parse(
    (opts as RequestInit).body as string
  ) as PermissionEvaluationRequest;

// answers every POST with one decision per check of its body
const mockEvaluations = (decision = decide) =>
  fetchMock.post(evaluationsPath, (_url, opts) => ({
    decisions: requestBody(opts).checks.map(decision),
  }));

// the checks of every POST, in request order
const sentChecks = () =>
  fetchMock
    .calls(evaluationsPath)
    .map(([, opts]) => requestBody(opts as RequestInit).checks);

const sleep = (ms: number) =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

// a check whose POST is sent and fails with 500
const expectFailedPost = () =>
  expect(loadPermission(topicCheck('public-a'))).rejects.toHaveProperty(
    'status',
    500
  );

describe('permissionBatcher', () => {
  beforeEach(() => {
    fetchMock.restore();
    resetPermissionBatcher({ suspendMs: SUSPEND_MS });
  });

  it('shouldBatchChecksOfOneWindowIntoOnePost', async () => {
    mockEvaluations();

    const first = loadPermission(topicCheck('public-a'));
    const second = loadPermission(topicCheck('private-b'));
    await sleep(2);
    const third = loadPermission(topicCheck('public-c'));

    await expect(Promise.all([first, second, third])).resolves.toEqual([
      true,
      false,
      true,
    ]);
    expect(sentChecks()).toEqual([
      [topicCheck('public-a'), topicCheck('private-b'), topicCheck('public-c')],
    ]);

    // a check made after the flush opens a new window
    await expect(loadPermission(topicCheck('public-d'))).resolves.toBe(true);
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(2);
  });

  it('shouldDeduplicateIdenticalChecks', async () => {
    mockEvaluations();

    const results = await Promise.all([
      loadPermission(topicCheck('public-a')),
      loadPermission(topicCheck('private-b')),
      loadPermission(topicCheck('public-a')),
    ]);

    expect(results).toEqual([true, false, true]);
    expect(sentChecks()).toEqual([
      [topicCheck('public-a'), topicCheck('private-b')],
    ]);
  });

  it('shouldSplitIntoChunksOf200', async () => {
    let answer = () => {};
    const answered = new Promise<void>((resolve) => {
      answer = resolve;
    });
    fetchMock.post(evaluationsPath, async (_url, opts) => {
      await answered;
      return { decisions: requestBody(opts).checks.map(decide) };
    });
    const checks = Array.from({ length: 450 }, (_, i) =>
      topicCheck(i % 3 === 0 ? `public-${i}` : `private-${i}`)
    );

    const results = Promise.all(checks.map((check) => loadPermission(check)));

    // every chunk is sent before any of them is answered
    await waitFor(() =>
      expect(fetchMock.calls(evaluationsPath)).toHaveLength(3)
    );
    answer();

    await expect(results).resolves.toEqual(checks.map(decide));
    expect(sentChecks().map((chunk) => chunk.length)).toEqual([200, 200, 50]);
    expect(sentChecks().flat()).toEqual(checks);
  });

  it('shouldTreatNonTrueDecisionsAsDenied', async () => {
    // the fifth check has no decision at all
    fetchMock.postOnce(evaluationsPath, {
      decisions: [true, 'true', 1, null],
    });
    const checks = ['a', 'b', 'c', 'd', 'e'].map((name) =>
      topicCheck(`public-${name}`)
    );

    await expect(
      Promise.all(checks.map((check) => loadPermission(check)))
    ).resolves.toEqual([true, false, false, false, false]);

    fetchMock.restore();
    fetchMock.postOnce(evaluationsPath, {});

    await expect(loadPermission(topicCheck('public-a'))).resolves.toBe(false);
  });

  it('shouldRejectAllAndToastOnceOnFailure', async () => {
    resetPermissionBatcher({ maxBatchSize: 2, suspendMs: SUSPEND_MS });
    // the first chunk fails, the second one is answered
    fetchMock.post(evaluationsPath, (_url, opts) => {
      const { checks } = requestBody(opts);
      return checks.length === 2 ? 500 : { decisions: checks.map(decide) };
    });

    const [a, b, aAgain, c] = await Promise.allSettled([
      loadPermission(topicCheck('public-a')),
      loadPermission(topicCheck('private-b')),
      loadPermission(topicCheck('public-a')),
      loadPermission(topicCheck('public-c')),
    ]);

    expect(sentChecks()).toEqual([
      [topicCheck('public-a'), topicCheck('private-b')],
      [topicCheck('public-c')],
    ]);
    expect(a.status).toBe('rejected');
    const error = (a as PromiseRejectedResult).reason;
    expect(error).toHaveProperty('status', 500);
    expect(b).toEqual({ status: 'rejected', reason: error });
    expect(aAgain).toEqual({ status: 'rejected', reason: error });
    expect(c).toEqual({ status: 'fulfilled', value: true });
    expect(showServerError).toHaveBeenCalledTimes(1);
    expect(showServerError).toHaveBeenCalledWith(error);
  });

  it('shouldNotCallServerWhileSuspended', async () => {
    let fail = () => {};
    fetchMock.postOnce(
      evaluationsPath,
      new Promise<number>((resolve) => {
        fail = () => resolve(500);
      })
    );
    const first = loadPermission(topicCheck('public-a'));
    await waitFor(() =>
      expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
    );
    // queued before the failure, flushed during the suspension
    const queued = loadPermission(topicCheck('public-b'));
    fail();

    await expect(first).rejects.toHaveProperty('status', 500);
    await expect(queued).rejects.toBeInstanceOf(PermissionsUnavailableError);
    await expect(loadPermission(topicCheck('public-c'))).rejects.toBeInstanceOf(
      PermissionsUnavailableError
    );
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
    expect(showServerError).toHaveBeenCalledTimes(1);

    // once the suspension is over, checks reach the server again
    await sleep(SUSPEND_MS + 20);
    fetchMock.restore();
    mockEvaluations();

    await expect(loadPermission(topicCheck('public-c'))).resolves.toBe(true);
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
  });

  it('shouldToastOnlyTheFirstFailureOfAnOutage', async () => {
    fetchMock.post(evaluationsPath, 500);

    await expectFailedPost();
    await sleep(SUSPEND_MS + 20);
    await expectFailedPost();

    expect(fetchMock.calls(evaluationsPath)).toHaveLength(2);
    expect(showServerError).toHaveBeenCalledTimes(1);
    // the failure that is not shown suspends the checks all the same
    await expect(loadPermission(topicCheck('public-a'))).rejects.toBeInstanceOf(
      PermissionsUnavailableError
    );
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(2);
  });

  it('shouldToastAgainAfterASuccessfulPost', async () => {
    let pdpDown = true;
    fetchMock.post(evaluationsPath, (_url, opts) =>
      pdpDown ? 500 : { decisions: requestBody(opts).checks.map(decide) }
    );

    await expectFailedPost();
    await sleep(SUSPEND_MS + 20);
    pdpDown = false;
    await expect(loadPermission(topicCheck('public-a'))).resolves.toBe(true);
    pdpDown = true;
    await expectFailedPost();

    expect(fetchMock.calls(evaluationsPath)).toHaveLength(3);
    expect(showServerError).toHaveBeenCalledTimes(2);
  });

  it('shouldToastAgainAfterReset', async () => {
    fetchMock.post(evaluationsPath, 500);

    await expectFailedPost();
    resetPermissionBatcher({ suspendMs: SUSPEND_MS });
    await expectFailedPost();

    expect(showServerError).toHaveBeenCalledTimes(2);
  });

  it('shouldNormalizeValueAndCluster', async () => {
    [
      ResourceType.KSQL,
      ResourceType.CLUSTERCONFIG,
      ResourceType.ACL,
      ResourceType.AUDIT,
      ResourceType.CLIENT_QUOTAS,
    ].forEach((resource) =>
      expect(
        normalizePermissionCheck({
          clusterName,
          resource,
          action: Action.VIEW,
          value: 'x',
        })
      ).toEqual({ clusterName, resource, action: Action.VIEW })
    );
    expect(
      normalizePermissionCheck({
        clusterName,
        resource: ResourceType.APPLICATIONCONFIG,
        action: Action.EDIT,
        value: 'x',
      })
    ).toEqual({
      resource: ResourceType.APPLICATIONCONFIG,
      action: Action.EDIT,
    });
    [
      ResourceType.TOPIC,
      ResourceType.CONSUMER,
      ResourceType.SCHEMA,
      ResourceType.CONNECT,
      ResourceType.CONNECTOR,
    ].forEach((resource) =>
      expect(
        normalizePermissionCheck({
          clusterName,
          resource,
          action: Action.VIEW,
          value: 'x',
        })
      ).toEqual({ clusterName, resource, action: Action.VIEW, value: 'x' })
    );
    // blank parts are dropped
    expect(
      normalizePermissionCheck({
        clusterName: ' ',
        resource: ResourceType.TOPIC,
        action: Action.CREATE,
        value: '',
      })
    ).toEqual({ resource: ResourceType.TOPIC, action: Action.CREATE });
    expect(permissionCheckKey(topicCheck(' ', Action.CREATE))).toBe(
      permissionCheckKey({
        clusterName,
        resource: ResourceType.TOPIC,
        action: Action.CREATE,
      })
    );
    expect(permissionCheckKey(topicCheck('a'))).not.toBe(
      permissionCheckKey(topicCheck('b'))
    );

    mockEvaluations(() => true);

    await Promise.all([
      loadPermission({
        clusterName,
        resource: ResourceType.KSQL,
        action: Action.EXECUTE,
        value: 'query-1',
      }),
      loadPermission({
        clusterName,
        resource: ResourceType.KSQL,
        action: Action.EXECUTE,
        value: 'query-2',
      }),
      loadPermission({
        clusterName,
        resource: ResourceType.APPLICATIONCONFIG,
        action: Action.VIEW,
      }),
    ]);

    expect(sentChecks()).toEqual([
      [
        { clusterName, resource: ResourceType.KSQL, action: Action.EXECUTE },
        { resource: ResourceType.APPLICATIONCONFIG, action: Action.VIEW },
      ],
    ]);
  });

  it('shouldResetState', async () => {
    mockEvaluations();
    // a queued check is dropped together with its flush timer
    loadPermission(topicCheck('public-a'));
    resetPermissionBatcher({ maxBatchSize: 1 });
    await sleep(30);
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(0);

    // the suspension is lifted
    fetchMock.restore();
    fetchMock.postOnce(evaluationsPath, 500);
    await expect(loadPermission(topicCheck('public-a'))).rejects.toHaveProperty(
      'status',
      500
    );
    await expect(loadPermission(topicCheck('public-a'))).rejects.toBeInstanceOf(
      PermissionsUnavailableError
    );
    resetPermissionBatcher();
    fetchMock.restore();
    mockEvaluations();

    await expect(
      Promise.all([
        loadPermission(topicCheck('public-a')),
        loadPermission(topicCheck('public-b')),
      ])
    ).resolves.toEqual([true, true]);
    // the default options are back: one POST for both checks
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
  });

  it('shouldNotLetRequestsSentBeforeResetSuspendOrToast', async () => {
    let fail = () => {};
    fetchMock.postOnce(
      evaluationsPath,
      new Promise<number>((resolve) => {
        fail = () => resolve(500);
      })
    );
    const stale = loadPermission(topicCheck('public-a'));
    await waitFor(() =>
      expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
    );

    resetPermissionBatcher({ suspendMs: SUSPEND_MS });
    fail();

    // its own caller still learns about the failure
    await expect(stale).rejects.toHaveProperty('status', 500);
    expect(showServerError).not.toHaveBeenCalled();
    fetchMock.restore();
    mockEvaluations();
    await expect(loadPermission(topicCheck('public-a'))).resolves.toBe(true);
  });

  it('shouldNotLetRequestsSentBeforeResetStartOrEndAnOutage', async () => {
    let failStale = () => {};
    let answerStale = () => {};
    // the first two POSTs are held until settled below, the others fail
    const held = [
      new Promise<number>((resolve) => {
        failStale = () => resolve(500);
      }),
      new Promise<object>((resolve) => {
        answerStale = () => resolve({ decisions: [true] });
      }),
    ];
    fetchMock.post(evaluationsPath, () => held.shift() ?? 500);
    const staleFailure = loadPermission(topicCheck('public-b'));
    await waitFor(() =>
      expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
    );
    const staleSuccess = loadPermission(topicCheck('public-c'));
    await waitFor(() =>
      expect(fetchMock.calls(evaluationsPath)).toHaveLength(2)
    );
    resetPermissionBatcher({ suspendMs: SUSPEND_MS });

    // a failure sent before the reset does not start the outage after it
    failStale();
    await expect(staleFailure).rejects.toHaveProperty('status', 500);
    await expectFailedPost();
    expect(showServerError).toHaveBeenCalledTimes(1);

    // and a success sent before the reset does not end it
    answerStale();
    await expect(staleSuccess).resolves.toBe(true);
    await sleep(SUSPEND_MS + 20);
    await expectFailedPost();
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(4);
    expect(showServerError).toHaveBeenCalledTimes(1);
  });
});
