import { Action, PermissionMode, ResourceType } from 'generated-sources';
import { useGetUserInfo } from 'lib/hooks/api/roles';
import { usePermissionChecks } from 'lib/hooks/api/permissions';

const VIEW_APPLICATION_CONFIG = [
  { resource: ResourceType.APPLICATIONCONFIG, action: Action.VIEW },
];

/**
 * Whether the user may configure the application (clusters). A disabled
 * permission is false and makes no request. In EVALUATE mode the server
 * decides on viewing the application config, which every application config
 * action implies (false while loading). Otherwise any application config
 * permission is enough: read from the raw permissions, because the roles map
 * drops permissions without clusters, as on the first run.
 */
export function useApplicationConfigPermission({
  enabled,
}: {
  enabled: boolean;
}): boolean {
  const { data } = useGetUserInfo();
  const evaluate =
    !!data?.rbacEnabled && data?.permissionMode === PermissionMode.EVALUATE;

  const allowedByServer = usePermissionChecks(
    VIEW_APPLICATION_CONFIG,
    enabled && evaluate
  );

  if (!enabled) return false;
  if (!data?.rbacEnabled) return true;
  if (evaluate) return allowedByServer;
  return !!data?.userInfo?.permissions.some(
    ({ resource }) => resource === ResourceType.APPLICATIONCONFIG
  );
}
