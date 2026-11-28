package io.kafbat.ui.service.rbac.authzen;

import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.Resource;
import io.kafbat.ui.model.rbac.permission.ConnectorAction;
import io.kafbat.ui.model.rbac.permission.PermissibleAction;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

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

  private static final AuthZenModel.Action CLUSTER_VIEW = new AuthZenModel.Action(CLUSTER_VIEW_ACTION);
  // lower-case names, computed once: the mapper runs for every accessed resource
  private static final Map<Resource, String> RESOURCE_TYPES = lowerCaseNames();
  // bounded by the number of action enum constants
  private static final Map<PermissibleAction, AuthZenModel.Action> ACTIONS = new ConcurrentHashMap<>();

  private final ResourceIdTemplate template;

  public AuthZenRequestMapper(ResourceIdTemplate template) {
    this.template = template;
  }

  /**
   * Returns the checks of the context, as a new list owned by the caller.
   */
  public List<Check> toChecks(AccessContext ctx) {
    String cluster = ctx.cluster();
    List<Check> checks = new ArrayList<>();
    if (cluster != null) {
      checks.add(new Check(
          new AuthZenModel.Resource(CLUSTER_TYPE, template.render(CLUSTER_TYPE, cluster, null),
              Map.of(PROP_CLUSTER, cluster)),
          CLUSTER_VIEW));
    }
    for (AccessContext.ResourceAccess access : ctx.accessedResources()) {
      String type = RESOURCE_TYPES.get(access.resourceType());
      Object resourceId = access.resourceId();
      String name = resourceId == null ? null : resourceId.toString();
      AuthZenModel.Resource resource = new AuthZenModel.Resource(
          type,
          template.render(type, cluster, name),
          properties(access, cluster, name));
      for (PermissibleAction action : access.requestedActions()) {
        checks.add(new Check(resource, action(action)));
      }
    }
    return checks;
  }

  private static AuthZenModel.Action action(PermissibleAction action) {
    return ACTIONS.computeIfAbsent(action, a -> new AuthZenModel.Action(a.name().toLowerCase(Locale.ROOT)));
  }

  private static Map<String, Object> properties(AccessContext.ResourceAccess access, @Nullable String cluster,
                                                @Nullable String name) {
    // the common shapes are built immutable right away; the record would copy any other map
    if (name == null) {
      return cluster == null ? Collections.emptyMap() : Map.of(PROP_CLUSTER, cluster);
    }
    if (cluster != null && access.resourceType() != Resource.CONNECTOR) {
      return Map.of(PROP_CLUSTER, cluster, PROP_NAME, name);
    }
    Map<String, Object> properties = HashMap.newHashMap(4);
    if (cluster != null) {
      properties.put(PROP_CLUSTER, cluster);
    }
    properties.put(PROP_NAME, name);
    if (access.resourceType() == Resource.CONNECTOR) {
      String delimiter = ConnectorAction.CONNECTOR_RESOURCE_DELIMITER;
      int at = name.indexOf(delimiter);
      if (at >= 0) {
        properties.put(PROP_CONNECT, name.substring(0, at));
        properties.put(PROP_CONNECTOR, name.substring(at + delimiter.length()));
      }
    }
    return properties;
  }

  private static Map<Resource, String> lowerCaseNames() {
    Map<Resource, String> names = new EnumMap<>(Resource.class);
    for (Resource resource : Resource.values()) {
      names.put(resource, resource.name().toLowerCase(Locale.ROOT));
    }
    return Collections.unmodifiableMap(names);
  }
}
