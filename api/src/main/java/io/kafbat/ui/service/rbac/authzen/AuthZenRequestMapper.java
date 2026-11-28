package io.kafbat.ui.service.rbac.authzen;

import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.Resource;
import io.kafbat.ui.model.rbac.permission.ConnectorAction;
import io.kafbat.ui.model.rbac.permission.PermissibleAction;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Translates an {@link AccessContext} into the list of AuthZEN {@link Check}s that must all be permitted.
 *
 * <p>A context with a cluster always starts with a synthetic {@code cluster} / {@code view} check. Resource checks
 * follow in the order of the accessed resources, one per requested action. Resource fallbacks (a connector falling
 * back to its connect) are deliberately not mapped: the PDP is the only source of truth.
 */
public class AuthZenRequestMapper {

  static final String CLUSTER_TYPE = "cluster";
  static final String CLUSTER_VIEW_ACTION = "view";

  static final String PROP_CLUSTER = "cluster";
  static final String PROP_NAME = "name";
  static final String PROP_CONNECT = "connect";
  static final String PROP_CONNECTOR = "connector";

  private final ResourceIdTemplate template;

  public AuthZenRequestMapper(ResourceIdTemplate template) {
    this.template = template;
  }

  public List<Check> toChecks(AccessContext ctx) {
    String cluster = ctx.cluster();
    List<Check> checks = new ArrayList<>();
    if (cluster != null) {
      checks.add(new Check(
          new AuthZenModel.Resource(
              CLUSTER_TYPE,
              template.render(CLUSTER_TYPE, cluster, null),
              Map.of(PROP_CLUSTER, cluster)),
          new AuthZenModel.Action(CLUSTER_VIEW_ACTION)));
    }
    for (AccessContext.ResourceAccess access : ctx.accessedResources()) {
      String type = access.resourceType().name().toLowerCase(Locale.ROOT);
      Object resourceId = access.resourceId();
      String name = resourceId == null ? null : resourceId.toString();
      AuthZenModel.Resource resource = new AuthZenModel.Resource(
          type,
          template.render(type, cluster, name),
          properties(access, cluster, name));
      for (PermissibleAction action : access.requestedActions()) {
        checks.add(new Check(resource, new AuthZenModel.Action(action.name().toLowerCase(Locale.ROOT))));
      }
    }
    return checks;
  }

  private static Map<String, Object> properties(AccessContext.ResourceAccess access, @Nullable String cluster,
                                                @Nullable String name) {
    Map<String, Object> properties = new LinkedHashMap<>();
    if (cluster != null) {
      properties.put(PROP_CLUSTER, cluster);
    }
    if (name != null) {
      properties.put(PROP_NAME, name);
      if (access.resourceType() == Resource.CONNECTOR) {
        String delimiter = ConnectorAction.CONNECTOR_RESOURCE_DELIMITER;
        int at = name.indexOf(delimiter);
        if (at >= 0) {
          properties.put(PROP_CONNECT, name.substring(0, at));
          properties.put(PROP_CONNECTOR, name.substring(at + delimiter.length()));
        }
      }
    }
    return properties;
  }
}
