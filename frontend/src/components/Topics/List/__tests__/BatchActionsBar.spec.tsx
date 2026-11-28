import React from 'react';
import fetchMock from 'fetch-mock';
import { screen, waitFor } from '@testing-library/react';
import { Row } from '@tanstack/react-table';
import { render, WithRoute } from 'lib/testHelpers';
import { clusterTopicsPath } from 'lib/paths';
import { externalTopicPayload } from 'lib/fixtures/topics';
import { resetPermissionBatcher } from 'lib/permissionBatcher';
import {
  Action,
  PermissionCheck,
  PermissionMode,
  ResourceType,
  Topic,
} from 'generated-sources';
import BatchActionsbar from 'components/Topics/List/BatchActionsBar';
import {
  evaluationsPath,
  mockPermissionEvaluations,
  sentPermissionChecks,
} from 'lib/hooks/__tests__/permissionTestUtils';

const clusterName = 'local';

const deleteButton = () =>
  screen.getByRole('button', { name: 'Delete selected topics' });
const copyButton = () =>
  screen.getByRole('button', { name: 'Copy selected topic' });
const purgeButton = () =>
  screen.getByRole('button', { name: 'Purge messages of selected topics' });

const renderBar = (
  topicNames: string[],
  userInfo: NonNullable<Parameters<typeof render>[1]>['userInfo']
) => {
  const rows = topicNames.map((name) => ({
    original: { ...externalTopicPayload, name },
  })) as unknown as Row<Topic>[];
  return render(
    <WithRoute path={clusterTopicsPath()}>
      <BatchActionsbar rows={rows} resetRowSelection={jest.fn()} />
    </WithRoute>,
    { initialEntries: [clusterTopicsPath(clusterName)], userInfo }
  );
};

const topicCheck = (action: Action, value: string) => ({
  clusterName,
  resource: ResourceType.TOPIC,
  action,
  value,
});

describe('BatchActionsBar', () => {
  beforeEach(() => {
    fetchMock.restore();
    resetPermissionBatcher({ windowMs: 1 });
  });

  it.each([undefined, PermissionMode.LIST])(
    'shouldRequireTheRolesToAllowEverySelectedTopic (%s)',
    (permissionMode) => {
      renderBar(['public-a', 'private-b'], {
        rbacFlag: true,
        permissionMode,
        roles: [
          {
            clusters: [clusterName],
            resource: ResourceType.TOPIC,
            value: 'public-.*',
            actions: [Action.DELETE],
          },
          {
            clusters: [clusterName],
            resource: ResourceType.TOPIC,
            value: '.*',
            actions: [Action.MESSAGES_DELETE],
          },
        ],
      });

      expect(deleteButton()).toBeDisabled();
      expect(purgeButton()).toBeEnabled();
      expect(fetchMock.calls()).toHaveLength(0);
    }
  );

  describe('in EVALUATE mode', () => {
    const evaluate = {
      rbacFlag: true,
      permissionMode: PermissionMode.EVALUATE,
    };

    it('shouldDisableDeletingWhenTheServerDeniesItForOneTopic', async () => {
      // the PDP allows everything but deleting "private-b"
      mockPermissionEvaluations(
        ({ action, value }: PermissionCheck) =>
          action !== Action.DELETE || value !== 'private-b'
      );
      renderBar(['public-a', 'private-b'], evaluate);

      expect(purgeButton()).toBeDisabled();
      await waitFor(() => expect(purgeButton()).toBeEnabled());
      expect(deleteButton()).toBeDisabled();
      // one topic only can be copied
      expect(copyButton()).toBeDisabled();

      expect(fetchMock.calls(evaluationsPath)).toHaveLength(1);
      const [checks] = sentPermissionChecks();
      expect(checks).toHaveLength(6);
      expect(checks).toEqual(
        expect.arrayContaining(
          [Action.DELETE, Action.CREATE, Action.MESSAGES_DELETE].flatMap(
            (action) => [
              topicCheck(action, 'public-a'),
              topicCheck(action, 'private-b'),
            ]
          )
        )
      );
    });

    it('shouldDisableCopyingWhenTheServerDeniesCreatingTheTopic', async () => {
      mockPermissionEvaluations(
        ({ action }: PermissionCheck) => action !== Action.CREATE
      );
      renderBar(['public-a'], evaluate);

      await waitFor(() => expect(deleteButton()).toBeEnabled());
      expect(purgeButton()).toBeEnabled();
      expect(copyButton()).toBeDisabled();
      expect(sentPermissionChecks()[0]).toContainEqual(
        topicCheck(Action.CREATE, 'public-a')
      );
    });
  });
});
