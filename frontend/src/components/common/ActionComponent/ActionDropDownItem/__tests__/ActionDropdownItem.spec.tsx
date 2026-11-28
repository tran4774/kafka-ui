import React from 'react';
import { useParams } from 'react-router-dom';
import fetchMock from 'fetch-mock';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { render } from 'lib/testHelpers';
import { resetPermissionBatcher } from 'lib/permissionBatcher';
import {
  Action,
  PermissionCheck,
  PermissionMode,
  ResourceType,
  UserPermission,
} from 'generated-sources';
import { Dropdown } from 'components/common/Dropdown';
import ActionDropdownItem from 'components/common/ActionComponent/ActionDropDownItem/ActionDropdownItem';
import { getDefaultActionMessage } from 'components/common/ActionComponent/ActionComponent';
import {
  clusterName,
  tooltipIsShowing,
} from 'components/common/ActionComponent/__tests__/fixtures';
import {
  evaluationsPath,
  holdPermissionEvaluations,
  mockPermissionEvaluations,
  sentPermissionChecks,
  waitForPermissionDecisions,
} from 'lib/hooks/__tests__/permissionTestUtils';

jest.mock('react-router-dom', () => ({
  ...jest.requireActual('react-router-dom'),
  useParams: jest.fn(),
}));

// operating a connector, which operating its connect allows in LIST mode too
const connectorPermission = {
  resource: ResourceType.CONNECTOR,
  action: Action.OPERATE,
  value: 'my-connect/my-connector',
};
const connectPermission = {
  resource: ResourceType.CONNECT,
  action: Action.OPERATE,
  value: 'my-connect',
};

const evaluate = { rbacFlag: true, permissionMode: PermissionMode.EVALUATE };

const roleFor = ({
  resource,
  action,
  value,
}: typeof connectPermission): UserPermission => ({
  clusters: [clusterName],
  resource,
  value,
  actions: [action],
});

const renderItem = (
  userInfo: NonNullable<Parameters<typeof render>[1]>['userInfo']
) =>
  render(
    <Dropdown>
      <ActionDropdownItem
        permission={connectorPermission}
        fallbackPermission={connectPermission}
      >
        Pause
      </ActionDropdownItem>
    </Dropdown>,
    { userInfo }
  );

const openItem = async () => {
  await userEvent.click(
    screen.getByRole('button', { name: 'Dropdown Toggle' })
  );
  return screen.getByRole('menuitem', { name: 'Pause' });
};

describe('ActionDropdownItem', () => {
  beforeEach(() => {
    fetchMock.restore();
    resetPermissionBatcher({ windowMs: 1 });
    (useParams as jest.Mock).mockReturnValue({ clusterName });
  });

  describe.each([undefined, PermissionMode.LIST])(
    'without permission mode or in LIST mode (%s)',
    (permissionMode) => {
      it.each([
        ['the fallback', [connectPermission], false],
        ['the primary', [connectorPermission], false],
        ['neither', [], true],
      ])(
        'shouldFollowTheRolesOfEitherPermission (roles allow %s)',
        async (_allowed, permissions, disabled) => {
          renderItem({
            rbacFlag: true,
            permissionMode,
            roles: permissions.map(roleFor),
          });

          const item = await openItem();

          if (disabled) {
            expect(item).toHaveAttribute('aria-disabled', 'true');
          } else {
            expect(item).not.toHaveAttribute('aria-disabled');
          }
          expect(fetchMock.calls()).toHaveLength(0);
        }
      );
    }
  );

  describe('in EVALUATE mode', () => {
    it('shouldAskForThePrimaryPermissionOnly', async () => {
      // the PDP would allow the fallback, but the server never falls back
      mockPermissionEvaluations(
        ({ resource }: PermissionCheck) => resource === ResourceType.CONNECT
      );
      renderItem(evaluate);

      const item = await openItem();
      await waitFor(() =>
        expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
      );
      await waitForPermissionDecisions();

      expect(item).toHaveAttribute('aria-disabled', 'true');
      expect(sentPermissionChecks()).toEqual([
        [{ clusterName, ...connectorPermission }],
      ]);
    });

    it('shouldBeDisabledWithTheDefaultTooltipUntilTheServerAllows', async () => {
      const release = holdPermissionEvaluations(() => true);
      renderItem(evaluate);

      const item = await openItem();
      await waitFor(() =>
        expect(fetchMock.calls(evaluationsPath)).toHaveLength(1)
      );

      expect(item).toHaveAttribute('aria-disabled', 'true');
      await tooltipIsShowing(item, getDefaultActionMessage());

      await act(async () => release());
      await waitFor(() => expect(item).not.toHaveAttribute('aria-disabled'));
    });
  });
});
