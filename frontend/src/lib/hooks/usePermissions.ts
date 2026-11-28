import { useContext } from 'react';
import { Action, PermissionMode, ResourceType } from 'generated-sources';
import { UserInfoRolesAccessContext } from 'components/contexts/UserInfoRolesAccessContext';
import { ClusterNameRoute } from 'lib/paths';
import { isPermitted } from 'lib/permissions';
import useAppParams from 'lib/hooks/useAppParams';
import { usePermissionChecks } from 'lib/hooks/api/permissions';

export interface PermissionItem {
  resource: ResourceType;
  action: Action;
  value?: string;
}

/**
 * Whether every item is allowed on the current cluster, e.g. an action on all
 * selected topics; true without items. In EVALUATE mode the server decides
 * all items in one request (false while loading), otherwise the roles do.
 */
export function usePermissions(items: PermissionItem[]): boolean {
  const { clusterName } = useAppParams<ClusterNameRoute>();
  const { roles, rbacFlag, permissionMode } = useContext(
    UserInfoRolesAccessContext
  );
  const evaluate = rbacFlag && permissionMode === PermissionMode.EVALUATE;

  const allowedByServer = usePermissionChecks(
    items.map((item) => ({ clusterName, ...item })),
    evaluate
  );

  if (items.length === 0) return true;
  if (evaluate) return allowedByServer;
  return items.every(({ resource, action, value }) =>
    isPermitted({ roles, resource, action, value, clusterName, rbacFlag })
  );
}
