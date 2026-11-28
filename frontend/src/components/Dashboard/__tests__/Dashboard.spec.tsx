import React from 'react';
import fetchMock from 'fetch-mock';
import { screen, waitFor } from '@testing-library/react';
import { render } from 'lib/testHelpers';
import { clustersPayload } from 'lib/fixtures/clusters';
import { useClusters } from 'lib/hooks/api/clusters';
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
import Dashboard from 'components/Dashboard/Dashboard';
import {
  evaluationsPath,
  mockPermissionEvaluations,
  sentPermissionChecks,
  waitForPermissionDecisions,
} from 'lib/hooks/__tests__/permissionTestUtils';

jest.mock('lib/hooks/api/clusters');
jest.mock('lib/hooks/api/roles');

// the button above the table and the one of every cluster row
const configureButtons = () => [
  screen.getByRole('button', { name: 'Configure new cluster' }),
  ...screen.getAllByRole('button', { name: 'Configure' }),
];

const renderDashboard = (authInfo: AuthenticationInfo) => {
  (useClusters as jest.Mock).mockReturnValue({
    data: clustersPayload,
    isFetched: true,
  });
  (useGetUserInfo as jest.Mock).mockReturnValue({ data: authInfo });
  render(<Dashboard />, { globalSettings: { hasDynamicConfig: true } });
};

const withPermissions = (
  permissionMode: PermissionMode | undefined,
  permissions: UserPermission[]
): AuthenticationInfo => ({
  rbacEnabled: true,
  permissionMode,
  userInfo: { username: 'admin', permissions },
});

describe('Dashboard', () => {
  beforeEach(() => {
    fetchMock.restore();
    resetPermissionBatcher({ windowMs: 1 });
  });

  it('enables configuring clusters when rbac is disabled', () => {
    renderDashboard({ rbacEnabled: false });

    const buttons = configureButtons();
    expect(buttons).toHaveLength(1 + clustersPayload.length);
    buttons.forEach((button) => expect(button).toBeEnabled());
  });

  describe.each([undefined, PermissionMode.LIST])(
    'without permission mode or in LIST mode (%s)',
    (permissionMode) => {
      it('enables configuring clusters with an application config permission of no cluster', () => {
        renderDashboard(
          withPermissions(permissionMode, [
            {
              clusters: [],
              resource: ResourceType.APPLICATIONCONFIG,
              actions: [Action.EDIT],
            },
          ])
        );

        configureButtons().forEach((button) => expect(button).toBeEnabled());
        expect(fetchMock.calls()).toHaveLength(0);
      });

      it('disables configuring clusters without an application config permission', () => {
        renderDashboard(
          withPermissions(permissionMode, [
            {
              clusters: [clustersPayload[0].name],
              resource: ResourceType.TOPIC,
              actions: [Action.VIEW],
            },
          ])
        );

        configureButtons().forEach((button) => expect(button).toBeDisabled());
        expect(fetchMock.calls()).toHaveLength(0);
      });
    }
  );

  describe('in EVALUATE mode', () => {
    // the server lists no permissions in this mode
    const authInfo = withPermissions(PermissionMode.EVALUATE, []);

    it('enables configuring clusters once the server allows viewing the application config', async () => {
      mockPermissionEvaluations(
        ({ resource, action }: PermissionCheck) =>
          resource === ResourceType.APPLICATIONCONFIG && action === Action.VIEW
      );
      renderDashboard(authInfo);

      const buttons = configureButtons();
      expect(buttons).toHaveLength(1 + clustersPayload.length);
      buttons.forEach((button) => expect(button).toBeDisabled());
      await waitFor(() =>
        buttons.forEach((button) => expect(button).toBeEnabled())
      );
      // one check for the whole page
      expect(sentPermissionChecks()).toEqual([
        [{ resource: ResourceType.APPLICATIONCONFIG, action: Action.VIEW }],
      ]);
    });

    it('disables configuring clusters when the server denies it', async () => {
      mockPermissionEvaluations(() => false);
      renderDashboard(authInfo);

      await waitFor(() =>
        expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
      );
      await waitForPermissionDecisions();

      configureButtons().forEach((button) => expect(button).toBeDisabled());
    });
  });
});
