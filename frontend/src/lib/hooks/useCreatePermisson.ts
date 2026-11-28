import { useContext } from 'react';
import { Action, PermissionMode, ResourceType } from 'generated-sources';
import { UserInfoRolesAccessContext } from 'components/contexts/UserInfoRolesAccessContext';
import { ClusterNameRoute } from 'lib/paths';
import { isPermittedToCreate } from 'lib/permissions';
import { usePermissionChecks } from 'lib/hooks/api/permissions';

import useAppParams from './useAppParams';

/**
 * In EVALUATE mode the server decides, by a CREATE check without a name
 * (false while loading), otherwise the roles of the user do.
 */
export function useCreatePermission(resource: ResourceType): boolean {
  const { clusterName } = useAppParams<ClusterNameRoute>();
  const { roles, rbacFlag, permissionMode } = useContext(
    UserInfoRolesAccessContext
  );
  const evaluate = rbacFlag && permissionMode === PermissionMode.EVALUATE;

  const allowedByServer = usePermissionChecks(
    [{ clusterName, resource, action: Action.CREATE }],
    evaluate
  );

  if (evaluate) return allowedByServer;
  return isPermittedToCreate({ roles, resource, clusterName, rbacFlag });
}
