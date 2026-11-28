import { useContext } from 'react';
import { Action, PermissionMode, ResourceType } from 'generated-sources';
import { UserInfoRolesAccessContext } from 'components/contexts/UserInfoRolesAccessContext';
import { ClusterNameRoute } from 'lib/paths';
import { isPermitted } from 'lib/permissions';
import useAppParams from 'lib/hooks/useAppParams';
import { usePermissionChecks } from 'lib/hooks/api/permissions';

/**
 * In EVALUATE mode the server decides every action (all of them must be
 * allowed; false while loading), otherwise the roles of the user do.
 * A disabled permission is false and makes no request.
 */
export function usePermission(
  resource: ResourceType,
  action: Action | Array<Action>,
  value?: string,
  options?: { enabled?: boolean }
): boolean {
  const { clusterName } = useAppParams<ClusterNameRoute>();
  const { roles, rbacFlag, permissionMode } = useContext(
    UserInfoRolesAccessContext
  );
  const evaluate = rbacFlag && permissionMode === PermissionMode.EVALUATE;
  const enabled = options?.enabled ?? true;
  const actions = Array.isArray(action) ? action : [action];

  const allowedByServer = usePermissionChecks(
    actions.map((a) => ({ clusterName, resource, action: a, value })),
    evaluate && enabled
  );

  if (!enabled) return false;
  if (evaluate) return allowedByServer;
  return isPermitted({ roles, resource, action, clusterName, value, rbacFlag });
}
