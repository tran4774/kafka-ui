import React from 'react';
import { useParams } from 'react-router-dom';
import fetchMock from 'fetch-mock';
import { act, renderHook, waitFor } from '@testing-library/react';
import { usePermission } from 'lib/hooks/usePermission';
import { isPermitted } from 'lib/permissions';
import { resetPermissionBatcher } from 'lib/permissionBatcher';
import { TestQueryClientProvider } from 'lib/testHelpers';
import {
  Action,
  PermissionCheck,
  PermissionMode,
  ResourceType,
} from 'generated-sources';
import {
  UserInfoRolesAccessContext,
  UserInfoType,
} from 'components/contexts/UserInfoRolesAccessContext';

import { clusterName1, modifiedData, clusterName2 } from './fixtures';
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

jest.mock('lib/errorHandling', () => ({
  ...jest.requireActual('lib/errorHandling'),
  showServerError: jest.fn(),
}));

describe('usePermission', () => {
  const customRenderer = ({
    resource,
    action,
    value,
    userInfo,
  }: {
    resource: ResourceType;
    action: Action;
    value?: string;
    userInfo: UserInfoType;
  }) =>
    renderHook(() => usePermission(resource, action, value), {
      wrapper: ({ children }) => (
        // issue in initialProps of wrapper
        <TestQueryClientProvider>
          <UserInfoRolesAccessContext.Provider value={userInfo}>
            {children}
          </UserInfoRolesAccessContext.Provider>
        </TestQueryClientProvider>
      ),
    });

  it('should check if the hook renders the same value as the isPermitted Headless logic method', () => {
    const permissionConfig = {
      resource: ResourceType.TOPIC,
      action: Action.CREATE,
      userInfo: {
        roles: modifiedData,
        rbacFlag: true,
        username: '',
      },
    };

    (useParams as jest.Mock).mockImplementation(() => ({
      clusterName: clusterName1,
    }));

    const { result } = customRenderer(permissionConfig);

    expect(result.current).toEqual(
      isPermitted({
        ...permissionConfig,
        roles: modifiedData,
        clusterName: clusterName1,
        rbacFlag: true,
      })
    );
  });

  it('should check if the hook renders the same value as the isPermitted Headless logic method for Schema', () => {
    const permissionConfig = {
      resource: ResourceType.SCHEMA,
      action: Action.CREATE,
      userInfo: {
        roles: modifiedData,
        rbacFlag: true,
        username: '',
      },
    };

    (useParams as jest.Mock).mockImplementation(() => ({
      clusterName: clusterName1,
    }));

    const { result } = customRenderer(permissionConfig);

    expect(result.current).toEqual(
      isPermitted({
        ...permissionConfig,
        roles: modifiedData,
        clusterName: clusterName1,
        rbacFlag: true,
      })
    );
  });

  it('should check if the hook renders the same value as the isPermitted Headless logic method for another Cluster', () => {
    const permissionConfig = {
      resource: ResourceType.SCHEMA,
      action: Action.CREATE,
      userInfo: {
        roles: modifiedData,
        rbacFlag: true,
        username: '',
      },
    };

    (useParams as jest.Mock).mockImplementation(() => ({
      clusterName: clusterName2,
    }));

    const { result } = customRenderer(permissionConfig);

    expect(result.current).toEqual(
      isPermitted({
        ...permissionConfig,
        roles: modifiedData,
        clusterName: clusterName2,
        rbacFlag: true,
      })
    );
  });

  describe('permission checks', () => {
    // stands in for the PDP: anything but DELETE on topics named "public-*"
    const decide = ({ action, value }: PermissionCheck) =>
      !!value?.startsWith('public-') && action !== Action.DELETE;

    const topicCheck = (action: Action, value?: string): PermissionCheck => ({
      clusterName: clusterName1,
      resource: ResourceType.TOPIC,
      action,
      value,
    });

    const renderTopicPermission = (
      userInfo: Partial<UserInfoType>,
      action: Action | Action[],
      value?: string,
      options?: { enabled?: boolean }
    ) =>
      renderPermissionHook(
        () => usePermission(ResourceType.TOPIC, action, value, options),
        { roles: modifiedData, rbacFlag: true, ...userInfo }
      );

    beforeEach(() => {
      fetchMock.restore();
      resetPermissionBatcher({ windowMs: 1 });
      mockPermissionEvaluations(decide);
      (useParams as jest.Mock).mockReturnValue({ clusterName: clusterName1 });
    });

    describe('without permission mode or in LIST mode', () => {
      it.each([undefined, PermissionMode.LIST])(
        'shouldDecideByTheRolesWithoutRequests (%s)',
        async (permissionMode) => {
          // the roles allow DELETE on every topic, the PDP would deny it
          const { result, queryClient } = renderTopicPermission(
            { permissionMode },
            Action.DELETE,
            'public-orders'
          );
          await act(waitForBatchWindow);

          expect(result.current).toBe(true);
          expect(queryClient.getQueryCache().getAll()).toHaveLength(0);
          expect(fetchMock.calls()).toHaveLength(0);
        }
      );

      it('shouldBeFalseWhenDisabled', () => {
        const { result } = renderTopicPermission(
          { permissionMode: PermissionMode.LIST },
          Action.DELETE,
          'public-orders',
          { enabled: false }
        );

        expect(result.current).toBe(false);
      });
    });

    describe('in EVALUATE mode', () => {
      const evaluate = { permissionMode: PermissionMode.EVALUATE };

      it('shouldBeFalseUntilTheServerAllows', async () => {
        const { result } = renderTopicPermission(
          evaluate,
          Action.VIEW,
          'public-orders'
        );

        expect(result.current).toBe(false);
        await waitFor(() => expect(result.current).toBe(true));
        expect(sentPermissionChecks()).toEqual([
          [topicCheck(Action.VIEW, 'public-orders')],
        ]);
      });

      it('shouldFollowTheServerRatherThanTheRoles', async () => {
        const { result, queryClient } = renderTopicPermission(
          evaluate,
          Action.DELETE,
          'public-orders'
        );

        await waitFor(() =>
          expect(permissionQueries(queryClient)[0].state.status).toBe('success')
        );
        expect(result.current).toBe(false);
      });

      it('shouldBeFalseWhenTheRequestFails', async () => {
        fetchMock.restore();
        fetchMock.post(evaluationsPath, 500);

        const { result, queryClient } = renderTopicPermission(
          evaluate,
          Action.VIEW,
          'public-orders'
        );

        await waitFor(() =>
          expect(permissionQueries(queryClient)[0].state.status).toBe('error')
        );
        expect(result.current).toBe(false);
      });

      it('shouldRequireEveryActionOfAnArray', async () => {
        const denied = renderTopicPermission(
          evaluate,
          [Action.VIEW, Action.DELETE],
          'public-orders'
        );
        const allowed = renderTopicPermission(
          evaluate,
          [Action.VIEW, Action.MESSAGES_READ],
          'public-orders'
        );

        await waitFor(() => expect(allowed.result.current).toBe(true));
        await waitFor(() =>
          expect(
            permissionQueries(denied.queryClient).map(({ state }) => state.data)
          ).toEqual([true, false])
        );
        expect(denied.result.current).toBe(false);
      });

      it('shouldCheckARepeatedActionOnce', async () => {
        const warn = jest.spyOn(console, 'warn');

        const { result, queryClient } = renderTopicPermission(
          evaluate,
          [Action.VIEW, Action.MESSAGES_READ, Action.VIEW],
          'public-orders'
        );
        await waitFor(() => expect(result.current).toBe(true));

        expect(permissionQueries(queryClient)).toHaveLength(2);
        expect(sentPermissionChecks()).toEqual([
          [
            topicCheck(Action.VIEW, 'public-orders'),
            topicCheck(Action.MESSAGES_READ, 'public-orders'),
          ],
        ]);
        expect(warn).not.toHaveBeenCalledWith(
          expect.stringContaining('Duplicate Queries')
        );
        warn.mockRestore();
      });

      it('shouldNotAskWhenDisabled', async () => {
        const { result, queryClient } = renderTopicPermission(
          evaluate,
          Action.VIEW,
          'public-orders',
          { enabled: false }
        );
        await act(waitForBatchWindow);

        expect(result.current).toBe(false);
        expect(queryClient.getQueryCache().getAll()).toHaveLength(0);
        expect(fetchMock.calls()).toHaveLength(0);
      });

      it('shouldNotAskWhenRbacIsDisabled', async () => {
        const { result } = renderTopicPermission(
          { ...evaluate, rbacFlag: false },
          Action.DELETE,
          'private-orders'
        );
        await act(waitForBatchWindow);

        expect(result.current).toBe(true);
        expect(fetchMock.calls()).toHaveLength(0);
      });
    });
  });
});
