import React from 'react';
import { useParams } from 'react-router-dom';
import fetchMock from 'fetch-mock';
import { act, renderHook, waitFor } from '@testing-library/react';
import { isPermittedToCreate } from 'lib/permissions';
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
import { useCreatePermission } from 'lib/hooks/useCreatePermisson';

import { modifiedData, clusterName1, clusterName2 } from './fixtures';
import {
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

describe('useCreatePermission', () => {
  const customRenderer = ({
    resource,
    userInfo,
  }: {
    resource: ResourceType;
    userInfo: UserInfoType;
  }) =>
    renderHook(() => useCreatePermission(resource), {
      wrapper: ({ children }) => (
        // issue in initialProps of wrapper
        <TestQueryClientProvider>
          <UserInfoRolesAccessContext.Provider value={userInfo}>
            {children}
          </UserInfoRolesAccessContext.Provider>
        </TestQueryClientProvider>
      ),
    });

  it('should check if the hook renders the same value as the isPermittedToCreate Headless logic method', () => {
    const permissionConfig = {
      resource: ResourceType.TOPIC,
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
      isPermittedToCreate({
        ...permissionConfig,
        roles: modifiedData,
        clusterName: clusterName1,
        rbacFlag: true,
      })
    );
  });

  it('should check if the hook renders the same value as the isPermittedToCreate Headless logic method for Schema', () => {
    const permissionConfig = {
      resource: ResourceType.SCHEMA,
      action: Action.CREATE,
      userInfo: {
        roles: modifiedData,
        rbacFlag: false,
        username: '',
      },
    };

    (useParams as jest.Mock).mockImplementation(() => ({
      clusterName: clusterName1,
    }));

    const { result } = customRenderer(permissionConfig);

    expect(result.current).toEqual(
      isPermittedToCreate({
        ...permissionConfig,
        roles: modifiedData,
        clusterName: clusterName1,
        rbacFlag: false,
      })
    );
  });

  it('should check if the hook renders the same value as the isPermittedToCreate Headless logic method for another Cluster', () => {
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
      isPermittedToCreate({
        ...permissionConfig,
        roles: modifiedData,
        clusterName: clusterName2,
        rbacFlag: true,
      })
    );
  });

  describe('permission checks', () => {
    // stands in for the PDP: allows creating any resource
    const decide = ({ action }: PermissionCheck) => action === Action.CREATE;

    const renderCreatePermission = (
      resource: ResourceType,
      permissionMode?: PermissionMode
    ) =>
      renderPermissionHook(() => useCreatePermission(resource), {
        roles: modifiedData,
        rbacFlag: true,
        permissionMode,
      });

    beforeEach(() => {
      fetchMock.restore();
      resetPermissionBatcher({ windowMs: 1 });
      mockPermissionEvaluations(decide);
      (useParams as jest.Mock).mockReturnValue({ clusterName: clusterName1 });
    });

    it.each([undefined, PermissionMode.LIST])(
      'shouldDecideByTheRolesWithoutRequests (%s)',
      async (permissionMode) => {
        // the roles allow creating topics, not schemas
        const topic = renderCreatePermission(
          ResourceType.TOPIC,
          permissionMode
        );
        const schema = renderCreatePermission(
          ResourceType.SCHEMA,
          permissionMode
        );
        await act(waitForBatchWindow);

        expect(topic.result.current).toBe(true);
        expect(schema.result.current).toBe(false);
        expect(topic.queryClient.getQueryCache().getAll()).toHaveLength(0);
        expect(fetchMock.calls()).toHaveLength(0);
      }
    );

    it('shouldAskForCreateWithoutAValueInEvaluateMode', async () => {
      const { result } = renderCreatePermission(
        ResourceType.TOPIC,
        PermissionMode.EVALUATE
      );

      expect(result.current).toBe(false);
      await waitFor(() => expect(result.current).toBe(true));
      const [[check]] = sentPermissionChecks();
      expect(check).toEqual({
        clusterName: clusterName1,
        resource: ResourceType.TOPIC,
        action: Action.CREATE,
      });
      expect(check).not.toHaveProperty('value');
    });

    it('shouldFollowTheServerRatherThanTheRolesInEvaluateMode', async () => {
      // the roles allow creating topics, not schemas
      const schema = renderCreatePermission(
        ResourceType.SCHEMA,
        PermissionMode.EVALUATE
      );
      await waitFor(() => expect(schema.result.current).toBe(true));

      fetchMock.restore();
      mockPermissionEvaluations(() => false);
      const topic = renderCreatePermission(
        ResourceType.TOPIC,
        PermissionMode.EVALUATE
      );
      await waitFor(() =>
        expect(permissionQueries(topic.queryClient)[0].state.status).toBe(
          'success'
        )
      );
      expect(topic.result.current).toBe(false);
    });
  });
});
