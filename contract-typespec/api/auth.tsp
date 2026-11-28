import "@typespec/openapi";

namespace Api;

using TypeSpec.Http;
using OpenAPI;

@tag("Authorization")
interface AuthorizationApi {
  @route("/api/authorization")
  @summary("Get user authorization related info")
  @operationId("getUserAuthInfo")
  @get
  getUserAuthInfo(): AuthenticationInfo;

  @route("/api/authorization/evaluations")
  @summary("Evaluate permissions of the current user")
  @operationId("evaluatePermissions")
  @post
  evaluatePermissions(@body request: PermissionEvaluationRequest): PermissionEvaluationResponse;
}

@route("/login")
@summary("Authenticate")
@operationId("authenticate")
@post
@tag("Unmapped")
op authenticate(@header contentType: "application/x-www-form-urlencoded", @body form: LoginForm): void | Http.Response<401>;


model LoginForm {
  username?: string;
  password?: string;
}

enum PermissionMode {
  LIST,
  EVALUATE,
}

model AuthenticationInfo {
  @doc("true if role based access control is enabled and granular permission access is required")
  rbacEnabled: boolean;
  @doc("LIST: userInfo.permissions is complete and evaluated by the client; EVALUATE: permissions are decided per check by POST /api/authorization/evaluations")
  permissionMode?: PermissionMode;
  userInfo?: UserInfo;
}

model PermissionCheck {
  @doc("required for every resource except APPLICATIONCONFIG")
  clusterName?: string;
  resource: ResourceType;
  action: Action;
  @doc("resource name (topic, consumer group, schema subject, connect, or connect/connector); omitted for a resource-type wide check such as CREATE. A check whose value is longer than 512 characters is denied")
  value?: string;
}

model PermissionEvaluationRequest {
  @doc("at most 200 checks per request")
  checks: PermissionCheck[];
}

model PermissionEvaluationResponse {
  @doc("one decision per check, in request order")
  decisions: boolean[];
}

model UserInfo {
  username: string;
  permissions: UserPermission[];
}


model UserPermission {
  clusters: string[];
  resource: ResourceType;
  value?: string;
  actions: Action[];
}
