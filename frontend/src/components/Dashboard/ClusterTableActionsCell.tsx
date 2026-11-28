import React from 'react';
import { Cluster } from 'generated-sources';
import { CellContext } from '@tanstack/react-table';
import { clusterConfigPath } from 'lib/paths';
import { GlobalSettingsContext } from 'components/contexts/GlobalSettingsContext';
import { useApplicationConfigPermission } from 'lib/hooks/useApplicationConfigPermission';
import { ActionCanButton } from 'components/common/ActionComponent';

type Props = CellContext<Cluster, unknown>;

const ClusterTableActionsCell: React.FC<Props> = ({ row }) => {
  const { name } = row.original;
  const appInfo = React.useContext(GlobalSettingsContext);

  const hasPermissions = useApplicationConfigPermission({
    enabled: appInfo.hasDynamicConfig,
  });

  const handleClick = (e: React.MouseEvent) => {
    e.stopPropagation();
  };

  return (
    <ActionCanButton
      buttonType="secondary"
      buttonSize="S"
      to={clusterConfigPath(name)}
      canDoAction={hasPermissions}
      onClick={handleClick}
    >
      Configure
    </ActionCanButton>
  );
};

export default ClusterTableActionsCell;
