import fetchMock from 'fetch-mock';
import { act, waitFor } from '@testing-library/react';
import { Action, PermissionCheck, ResourceType } from 'generated-sources';
import { showServerError } from 'lib/errorHandling';
import { permissionKeys, usePermissionChecks } from 'lib/hooks/api/permissions';
import { resetPermissionBatcher } from 'lib/permissionBatcher';
import {
  evaluationsPath,
  mockPermissionEvaluations,
  permissionQueries,
  renderPermissionHook,
  sentPermissionChecks,
  waitForBatchWindow,
} from 'lib/hooks/__tests__/permissionTestUtils';

jest.mock('lib/errorHandling', () => ({
  ...jest.requireActual('lib/errorHandling'),
  showServerError: jest.fn(),
}));

const clusterName = 'local';

const topicCheck = (value: string, action = Action.VIEW): PermissionCheck => ({
  clusterName,
  resource: ResourceType.TOPIC,
  action,
  value,
});

const ksqlCheck = (value?: string): PermissionCheck => ({
  clusterName,
  resource: ResourceType.KSQL,
  action: Action.EXECUTE,
  value,
});

const renderChecks = (checks: PermissionCheck[], active = true) =>
  renderPermissionHook(() => usePermissionChecks(checks, active));

describe('permissionKeys', () => {
  it('shouldBuildTheKeyOfTheNormalizedCheck', () => {
    expect(permissionKeys.check(topicCheck('orders'))).toEqual([
      'permission',
      clusterName,
      ResourceType.TOPIC,
      Action.VIEW,
      'orders',
    ]);
    expect(permissionKeys.check(ksqlCheck('stream'))).toEqual([
      'permission',
      clusterName,
      ResourceType.KSQL,
      Action.EXECUTE,
      '',
    ]);
    expect(
      permissionKeys.check({
        clusterName,
        resource: ResourceType.APPLICATIONCONFIG,
        action: Action.VIEW,
      })
    ).toEqual([
      'permission',
      '',
      ResourceType.APPLICATIONCONFIG,
      Action.VIEW,
      '',
    ]);
    expect(permissionKeys.check(topicCheck(' ', Action.CREATE))).toEqual([
      'permission',
      clusterName,
      ResourceType.TOPIC,
      Action.CREATE,
      '',
    ]);
  });
});

describe('usePermissionChecks', () => {
  beforeEach(() => {
    fetchMock.restore();
    resetPermissionBatcher({ windowMs: 1 });
  });

  it('shouldBeFalseUntilEveryCheckIsAllowed', async () => {
    mockPermissionEvaluations();

    const { result } = renderChecks([
      topicCheck('public-a'),
      topicCheck('public-b'),
    ]);

    expect(result.current).toBe(false);
    await waitFor(() => expect(result.current).toBe(true));
    expect(sentPermissionChecks()).toEqual([
      [topicCheck('public-a'), topicCheck('public-b')],
    ]);
  });

  it('shouldBeFalseWhenOneCheckIsDenied', async () => {
    mockPermissionEvaluations();

    const { result, queryClient } = renderChecks([
      topicCheck('public-a'),
      topicCheck('private-b'),
    ]);

    await waitFor(() =>
      expect(
        permissionQueries(queryClient).map(({ state }) => state.data)
      ).toEqual([true, false])
    );
    expect(result.current).toBe(false);
  });

  it('shouldBeFalseWithoutChecks', async () => {
    mockPermissionEvaluations();

    const { result } = renderChecks([]);
    await act(waitForBatchWindow);

    expect(result.current).toBe(false);
    expect(fetchMock.calls()).toHaveLength(0);
  });

  it('shouldMakeNoQueryAndNoRequestWhileInactive', async () => {
    mockPermissionEvaluations();

    const { result, queryClient } = renderChecks(
      [topicCheck('public-a')],
      false
    );
    await act(waitForBatchWindow);

    expect(result.current).toBe(false);
    expect(queryClient.getQueryCache().getAll()).toHaveLength(0);
    expect(fetchMock.calls()).toHaveLength(0);
  });

  it('shouldBeFalseWhenTheRequestFails', async () => {
    fetchMock.post(evaluationsPath, 500);

    const { result, queryClient } = renderChecks([topicCheck('public-a')]);

    await waitFor(() =>
      expect(permissionQueries(queryClient)[0].state.status).toBe('error')
    );
    expect(result.current).toBe(false);
  });

  it('shouldBeFalseWhenARefetchFailsAfterAnAllowedDecision', async () => {
    let pdpDown = false;
    fetchMock.post(evaluationsPath, () =>
      pdpDown ? 500 : { decisions: [true] }
    );
    const { result, queryClient } = renderChecks([topicCheck('public-a')]);
    await waitFor(() => expect(result.current).toBe(true));

    pdpDown = true;
    await act(() =>
      queryClient.refetchQueries({ queryKey: permissionKeys.all })
    );

    await waitFor(() => expect(result.current).toBe(false));
    // the earlier decision is still cached, but not trusted
    expect(permissionQueries(queryClient)[0].state).toMatchObject({
      status: 'error',
      data: true,
    });
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(2);
  });

  it('shouldMakeOneQueryPerDistinctCheck', async () => {
    const warn = jest.spyOn(console, 'warn');
    mockPermissionEvaluations(() => true);

    // KSQL checks never carry a value, so these three are one check
    const { result, queryClient } = renderChecks([
      topicCheck('public-a'),
      topicCheck('public-a'),
      ksqlCheck('stream-1'),
      ksqlCheck('stream-2'),
      ksqlCheck(),
    ]);
    await waitFor(() => expect(result.current).toBe(true));

    expect(permissionQueries(queryClient)).toHaveLength(2);
    expect(sentPermissionChecks()).toEqual([
      [topicCheck('public-a'), ksqlCheck()],
    ]);
    expect(warn).not.toHaveBeenCalledWith(
      expect.stringContaining('Duplicate Queries')
    );
    warn.mockRestore();
  });

  it('shouldMarkItsQueriesSilent', async () => {
    mockPermissionEvaluations();

    const { result, queryClient } = renderChecks([
      topicCheck('public-a'),
      topicCheck('public-b'),
    ]);
    await waitFor(() => expect(result.current).toBe(true));

    // App's QueryCache.onError skips them: the batcher shows the error once
    const queries = permissionQueries(queryClient);
    expect(queries).toHaveLength(2);
    queries.forEach(({ meta }) => expect(meta).toEqual({ silent: true }));
  });

  it('shouldReuseARecentDecision', async () => {
    mockPermissionEvaluations();
    let secondMounted = false;

    const { result, rerender } = renderPermissionHook(() => [
      usePermissionChecks([topicCheck('public-a')], true),
      usePermissionChecks([topicCheck('public-a')], secondMounted),
    ]);
    await waitFor(() => expect(result.current).toEqual([true, false]));

    secondMounted = true;
    rerender();
    await act(waitForBatchWindow);

    expect(result.current).toEqual([true, true]);
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
  });

  describe('asking again', () => {
    beforeEach(() => {
      jest.useFakeTimers();
    });

    afterEach(() => {
      jest.useRealTimers();
    });

    // moves the fake clock on, with the requests and renders it lets happen
    const advance = (ms: number) =>
      act(() => jest.advanceTimersByTimeAsync(ms));

    it('shouldAskAgainFifteenSecondsAfterAFailedRequest', async () => {
      let pdpDown = true;
      fetchMock.post(evaluationsPath, () =>
        pdpDown ? 500 : { decisions: [true] }
      );
      const { result, queryClient } = renderChecks([topicCheck('public-a')]);
      await advance(100);
      expect(permissionQueries(queryClient)[0].state.status).toBe('error');
      expect(result.current).toBe(false);

      // the server is back, but it is not asked before the 15 s are over
      pdpDown = false;
      await advance(14_800);
      expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
      expect(result.current).toBe(false);

      await advance(200);
      expect(sentPermissionChecks()).toEqual([
        [topicCheck('public-a')],
        [topicCheck('public-a')],
      ]);
      expect(result.current).toBe(true);
    });

    it('shouldKeepAskingInOnePostWhileTheRequestsFail', async () => {
      let pdpDown = true;
      fetchMock.post(evaluationsPath, () =>
        pdpDown ? 500 : { decisions: [true, true] }
      );
      const checks = [topicCheck('public-a'), topicCheck('public-b')];
      const { result } = renderChecks(checks);
      await advance(100);

      await advance(15_000);
      expect(sentPermissionChecks()).toEqual([checks, checks]);
      expect(result.current).toBe(false);

      pdpDown = false;
      await advance(15_000);
      expect(sentPermissionChecks()).toEqual([checks, checks, checks]);
      expect(result.current).toBe(true);
      // one outage, one error shown
      expect(showServerError).toHaveBeenCalledTimes(1);
    });

    it('shouldNotAskAgainForADecision', async () => {
      mockPermissionEvaluations();
      const { queryClient } = renderChecks([
        topicCheck('public-a'),
        topicCheck('private-b'),
      ]);
      await advance(100);
      expect(
        permissionQueries(queryClient).map(({ state }) => state.data)
      ).toEqual([true, false]);

      // long past the retry interval and the stale time
      await advance(60_000);
      expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
      expect(
        permissionQueries(queryClient).map(({ state }) => state.status)
      ).toEqual(['success', 'success']);
    });
  });
});
