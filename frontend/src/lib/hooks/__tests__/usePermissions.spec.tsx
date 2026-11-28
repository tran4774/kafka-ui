import { useParams } from 'react-router-dom';
import fetchMock from 'fetch-mock';
import { act, waitFor } from '@testing-library/react';
import { usePermissions } from 'lib/hooks/usePermissions';
import { resetPermissionBatcher } from 'lib/permissionBatcher';
import { Action, PermissionMode, ResourceType } from 'generated-sources';

import { clusterName1, modifiedData } from './fixtures';
import {
  evaluationsPath,
  mockPermissionEvaluations,
  permissionQueries,
  renderPermissionHook,
  sentPermissionChecks,
  waitForBatchWindow,
} from './permissionTestUtils';

jest.mock('react-router-dom', () => ({
  ...jest.requireActual('react-router-dom'),
  useParams: jest.fn(),
}));

const topics = (action: Action, names: string[]) =>
  names.map((value) => ({ resource: ResourceType.TOPIC, action, value }));

const renderPermissions = (
  items: ReturnType<typeof topics>,
  permissionMode?: PermissionMode
) =>
  renderPermissionHook(() => usePermissions(items), {
    roles: modifiedData,
    rbacFlag: true,
    permissionMode,
  });

describe('usePermissions', () => {
  beforeEach(() => {
    fetchMock.restore();
    resetPermissionBatcher({ windowMs: 1 });
    // the PDP allows topics named "public-*"
    mockPermissionEvaluations();
    (useParams as jest.Mock).mockReturnValue({ clusterName: clusterName1 });
  });

  it.each([undefined, PermissionMode.LIST])(
    'shouldRequireEveryItemByTheRolesWithoutRequests (%s)',
    async (permissionMode) => {
      // the roles allow MESSAGES_DELETE on topics named "test*" only
      const allowed = renderPermissions(
        topics(Action.MESSAGES_DELETE, ['test-1', 'test-2']),
        permissionMode
      );
      const denied = renderPermissions(
        topics(Action.MESSAGES_DELETE, ['test-1', 'test-2', 'public-c']),
        permissionMode
      );
      await act(waitForBatchWindow);

      expect(allowed.result.current).toBe(true);
      expect(denied.result.current).toBe(false);
      expect(denied.queryClient.getQueryCache().getAll()).toHaveLength(0);
      expect(fetchMock.calls()).toHaveLength(0);
    }
  );

  it('shouldAskForEveryItemInOneRequestInEvaluateMode', async () => {
    const items = topics(Action.DELETE, ['public-a', 'public-b', 'public-c']);

    const { result } = renderPermissions(items, PermissionMode.EVALUATE);

    expect(result.current).toBe(false);
    await waitFor(() => expect(result.current).toBe(true));
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
    expect(sentPermissionChecks()).toEqual([
      items.map((item) => ({ clusterName: clusterName1, ...item })),
    ]);
  });

  it('shouldBeFalseWhenTheServerDeniesOneItemInEvaluateMode', async () => {
    // the roles allow DELETE on every topic
    const { result, queryClient } = renderPermissions(
      topics(Action.DELETE, ['public-a', 'private-b', 'public-c']),
      PermissionMode.EVALUATE
    );

    await waitFor(() =>
      expect(
        permissionQueries(queryClient).map(({ state }) => state.data)
      ).toEqual([true, false, true])
    );
    expect(result.current).toBe(false);
    expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
  });

  it.each([undefined, PermissionMode.LIST, PermissionMode.EVALUATE])(
    'shouldAllowAnEmptySelection (%s)',
    async (permissionMode) => {
      const { result } = renderPermissions([], permissionMode);
      await act(waitForBatchWindow);

      expect(result.current).toBe(true);
      expect(fetchMock.calls()).toHaveLength(0);
    }
  );
});
