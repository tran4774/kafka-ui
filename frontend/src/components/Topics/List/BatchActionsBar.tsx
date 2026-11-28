import React from 'react';
import { Row } from '@tanstack/react-table';
import { Action, Topic, ResourceType } from 'generated-sources';
import useAppParams from 'lib/hooks/useAppParams';
import { ClusterName } from 'lib/interfaces/cluster';
import {
  topicKeys,
  useClearTopicMessages,
  useDeleteTopic,
} from 'lib/hooks/api/topics';
import { useConfirm } from 'lib/hooks/useConfirm';
import { clusterTopicCopyRelativePath } from 'lib/paths';
import { useQueryClient } from '@tanstack/react-query';
import { ActionCanButton } from 'components/common/ActionComponent';
import { usePermissions } from 'lib/hooks/usePermissions';

interface BatchActionsbarProps {
  rows: Row<Topic>[];
  resetRowSelection(): void;
}

const BatchActionsbar: React.FC<BatchActionsbarProps> = ({
  rows,
  resetRowSelection,
}) => {
  const { clusterName } = useAppParams<{ clusterName: ClusterName }>();
  const confirm = useConfirm();
  const deleteTopic = useDeleteTopic(clusterName);
  const selectedTopics = rows.map(({ original }) => original.name);
  const client = useQueryClient();

  const clearMessages = useClearTopicMessages(clusterName);
  const clearTopicMessagesHandler = async (topicName: Topic['name']) => {
    await clearMessages.mutateAsync(topicName);
  };
  const deleteTopicsHandler = () => {
    confirm('Are you sure you want to remove selected topics?', async () => {
      try {
        await Promise.all(
          selectedTopics.map((topicName) => deleteTopic.mutateAsync(topicName))
        );
        resetRowSelection();
      } catch {
        // do nothing;
      }
    });
  };

  const purgeTopicsHandler = () => {
    confirm(
      'Are you sure you want to purge messages of selected topics?',
      async () => {
        try {
          await Promise.all(
            selectedTopics.map((topicName) =>
              clearTopicMessagesHandler(topicName)
            )
          );
          resetRowSelection();
        } catch {
          // do nothing;
        } finally {
          client.invalidateQueries({ queryKey: topicKeys.all(clusterName) });
        }
      }
    );
  };

  type Tuple = [string, string];

  const getCopyTopicPath = () => {
    if (!rows.length) {
      return {
        pathname: '',
        search: '',
      };
    }
    const topic = rows[0].original;

    const search = Object.keys(topic).reduce((acc: Tuple[], key) => {
      const value = topic[key as keyof typeof topic];
      if (!value || key === 'partitions' || key === 'internal') {
        return acc;
      }
      const tuple: Tuple = [key, value.toString()];
      return [...acc, tuple];
    }, []);

    return {
      pathname: clusterTopicCopyRelativePath,
      search: new URLSearchParams(search).toString(),
    };
  };
  // the action on every selected topic
  const selectedTopicsPermissions = (action: Action) =>
    selectedTopics.map((value) => ({
      resource: ResourceType.TOPIC,
      action,
      value,
    }));

  const canDeleteSelectedTopics = usePermissions(
    selectedTopicsPermissions(Action.DELETE)
  );
  const canCopySelectedTopic = usePermissions(
    selectedTopicsPermissions(Action.CREATE)
  );
  const canPurgeSelectedTopics = usePermissions(
    selectedTopicsPermissions(Action.MESSAGES_DELETE)
  );

  return (
    <>
      <ActionCanButton
        buttonSize="M"
        buttonType="secondary"
        onClick={deleteTopicsHandler}
        disabled={!selectedTopics.length}
        canDoAction={canDeleteSelectedTopics}
      >
        Delete selected topics
      </ActionCanButton>
      <ActionCanButton
        buttonSize="M"
        buttonType="secondary"
        disabled={selectedTopics.length !== 1}
        canDoAction={canCopySelectedTopic}
        to={getCopyTopicPath()}
      >
        Copy selected topic
      </ActionCanButton>
      <ActionCanButton
        buttonSize="M"
        buttonType="secondary"
        onClick={purgeTopicsHandler}
        disabled={!selectedTopics.length}
        canDoAction={canPurgeSelectedTopics}
      >
        Purge messages of selected topics
      </ActionCanButton>
    </>
  );
};

export default BatchActionsbar;
