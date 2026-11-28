import fetchMock from 'fetch-mock';
import { act, waitFor } from '@testing-library/react';
import { useApplicationConfigPermission } from 'lib/hooks/useApplicationConfigPermission';
import { useGetUserInfo } from 'lib/hooks/api/roles';
import { resetPermissionBatcher } from 'lib/permissionBatcher';
import {
  Action,
  AuthenticationInfo,
  PermissionCheck,
  PermissionMode,
  ResourceType,
  UserPermission,
} from 'generated-sources';

import {
  mockPermissionEvaluations,
  permissionQueries,
  renderPermissionHook,
  sentPermissionChecks,
  waitForBatchWindow,
} from './permissionTestUtils';

jest.mock('lib/hooks/api/roles');

// stands in for the PDP: allows viewing the application config
const decide = ({ resource, action }: PermissionCheck) =>
  resource === ResourceType.APPLICATIONCONFIG && action === Action.VIEW;

const mockUserInfo = (data: AuthenticationInfo) =>
  (useGetUserInfo as jest.Mock).mockReturnValue({ data });

const withPermissions = (
  permissionMode: PermissionMode | undefined,
  permissions: UserPermission[]
): AuthenticationInfo => ({
  rbacEnabled: true,
  permissionMode,
  userInfo: { username: 'admin', permissions },
});

// an application config permission has no cluster, as on the first run
const applicationConfigPermission: UserPermission = {
  clusters: [],
  resource: ResourceType.APPLICATIONCONFIG,
  actions: [Action.EDIT],
};

const topicPermission: UserPermission = {
  clusters: ['local'],
  resource: ResourceType.TOPIC,
  actions: [Action.VIEW],
};

const renderPermission = (enabled = true) =>
  renderPermissionHook(() => useApplicationConfigPermission({ enabled }));

describe('useApplicationConfigPermission', () => {
  beforeEach(() => {
    fetchMock.restore();
    resetPermissionBatcher({ windowMs: 1 });
    mockPermissionEvaluations(decide);
  });

  it('shouldAllowWhenRbacIsDisabled', async () => {
    mockUserInfo({ rbacEnabled: false, permissionMode: PermissionMode.LIST });

    const { result } = renderPermission();
    await act(waitForBatchWindow);

    expect(result.current).toBe(true);
    expect(fetchMock.calls()).toHaveLength(0);
  });

  describe.each([undefined, PermissionMode.LIST])(
    'without permission mode or in LIST mode (%s)',
    (permissionMode) => {
      it('shouldAllowWithAnApplicationConfigPermissionOfNoCluster', async () => {
        mockUserInfo(
          withPermissions(permissionMode, [
            topicPermission,
            applicationConfigPermission,
          ])
        );

        const { result, queryClient } = renderPermission();
        await act(waitForBatchWindow);

        expect(result.current).toBe(true);
        expect(queryClient.getQueryCache().getAll()).toHaveLength(0);
        expect(fetchMock.calls()).toHaveLength(0);
      });

      it('shouldDenyWithoutAnApplicationConfigPermission', () => {
        mockUserInfo(withPermissions(permissionMode, [topicPermission]));

        const { result } = renderPermission();

        expect(result.current).toBe(false);
      });

      it('shouldBeFalseWhenDisabled', () => {
        mockUserInfo(
          withPermissions(permissionMode, [applicationConfigPermission])
        );

        const { result } = renderPermission(false);

        expect(result.current).toBe(false);
      });
    }
  );

  describe('in EVALUATE mode', () => {
    beforeEach(() => {
      // the server lists no permissions in this mode
      mockUserInfo(withPermissions(PermissionMode.EVALUATE, []));
    });

    it('shouldNotAskWhenDisabled', async () => {
      const { result, queryClient } = renderPermission(false);
      await act(waitForBatchWindow);

      expect(result.current).toBe(false);
      expect(queryClient.getQueryCache().getAll()).toHaveLength(0);
      expect(fetchMock.calls()).toHaveLength(0);
    });

    it('shouldAskToViewTheApplicationConfigWithoutACluster', async () => {
      const { result } = renderPermission();

      expect(result.current).toBe(false);
      await waitFor(() => expect(result.current).toBe(true));
      const [[check]] = sentPermissionChecks();
      expect(check).toEqual({
        resource: ResourceType.APPLICATIONCONFIG,
        action: Action.VIEW,
      });
      expect(check).not.toHaveProperty('clusterName');
    });

    it('shouldBeFalseWhenTheServerDenies', async () => {
      fetchMock.restore();
      mockPermissionEvaluations(() => false);

      const { result, queryClient } = renderPermission();

      await waitFor(() =>
        expect(permissionQueries(queryClient)[0].state.status).toBe('success')
      );
      expect(result.current).toBe(false);
    });
  });
});
