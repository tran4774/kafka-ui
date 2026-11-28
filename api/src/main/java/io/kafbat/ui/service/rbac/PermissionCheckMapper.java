package io.kafbat.ui.service.rbac;

import io.kafbat.ui.model.ActionDTO;
import io.kafbat.ui.model.PermissionCheckDTO;
import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.AccessContext.AccessContextBuilder;
import io.kafbat.ui.model.rbac.Resource;
import io.kafbat.ui.model.rbac.permission.AclAction;
import io.kafbat.ui.model.rbac.permission.ApplicationConfigAction;
import io.kafbat.ui.model.rbac.permission.AuditAction;
import io.kafbat.ui.model.rbac.permission.ClientQuotaAction;
import io.kafbat.ui.model.rbac.permission.ClusterConfigAction;
import io.kafbat.ui.model.rbac.permission.ConnectAction;
import io.kafbat.ui.model.rbac.permission.ConnectorAction;
import io.kafbat.ui.model.rbac.permission.ConsumerGroupAction;
import io.kafbat.ui.model.rbac.permission.KsqlAction;
import io.kafbat.ui.model.rbac.permission.PermissibleAction;
import io.kafbat.ui.model.rbac.permission.SchemaAction;
import io.kafbat.ui.model.rbac.permission.TopicAction;
import io.kafbat.ui.service.ClustersStorage;
import jakarta.annotation.Nullable;
import java.util.List;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.springframework.stereotype.Component;

/**
 * Turns a permission check of the web UI (cluster, resource type, action, optional resource name) into the
 * {@link AccessContext} the corresponding operation is authorized with. A check that cannot describe a real operation
 * maps to {@link Optional#empty()}, which callers treat as denied.
 */
@Component
@RequiredArgsConstructor
public class PermissionCheckMapper {

  /**
   * Longer resource names are denied without asking anyone: real names are far shorter (Kafka topic names have at
   * most 249 characters), and arbitrary long values would only bloat the PDP decision cache.
   */
  static final int MAX_VALUE_LENGTH = 512;

  private final ClustersStorage clustersStorage;

  public Optional<AccessContext> toAccessContext(@Nullable PermissionCheckDTO check) {
    if (check == null || check.getResource() == null || check.getAction() == null) {
      return Optional.empty();
    }
    Resource resource = Resource.fromString(check.getResource().getValue());
    PermissibleAction action = resource == null ? null : parseAction(resource, check.getAction());
    if (action == null) {
      return Optional.empty();
    }
    AccessContextBuilder builder = AccessContext.builder();
    if (resource != Resource.APPLICATIONCONFIG) {
      String cluster = check.getClusterName();
      // a cluster that does not exist cannot be operated on; also keeps junk names away from the PDP and its cache
      if (StringUtils.isBlank(cluster) || clustersStorage.getClusterByName(cluster).isEmpty()) {
        return Optional.empty();
      }
      builder.cluster(cluster);
    }
    String value = StringUtils.isBlank(check.getValue()) ? null : check.getValue();
    if (value != null && value.length() > MAX_VALUE_LENGTH) {
      return Optional.empty();
    }
    return withResource(builder, action, value).map(AccessContextBuilder::build);
  }

  /**
   * The action itself, without the actions it implies (those would only add PDP checks). {@code ALL} is a grant, not
   * an operation, and an action that does not exist for the resource is invalid.
   */
  @Nullable
  private static PermissibleAction parseAction(Resource resource, ActionDTO action) {
    if (action == ActionDTO.ALL) {
      return null;
    }
    try {
      List<PermissibleAction> parsed = resource.parseActionsWithDependantsUnnest(List.of(action.getValue()));
      return parsed.isEmpty() ? null : parsed.getFirst();
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static Optional<AccessContextBuilder> withResource(AccessContextBuilder builder, PermissibleAction action,
                                                             @Nullable String value) {
    return switch (action) {
      case ApplicationConfigAction a -> Optional.of(builder.applicationConfigActions(a));
      case ClusterConfigAction a -> Optional.of(builder.clusterConfigActions(a));
      case TopicAction a -> Optional.of(builder.topicActions(value, a));
      case ConsumerGroupAction a -> Optional.of(builder.consumerGroupActions(value, a));
      // the global compatibility change never names a subject, see SchemasController
      case SchemaAction a when a == SchemaAction.MODIFY_GLOBAL_COMPATIBILITY ->
          Optional.of(builder.schemaGlobalCompatChange());
      case SchemaAction a -> Optional.of(builder.schemaActions(value, a));
      case ConnectAction a -> Optional.of(builder.connectActions(value, a));
      case ConnectorAction a -> connector(builder, value, a);
      case KsqlAction a -> Optional.of(builder.ksqlActions(a));
      case AclAction a -> Optional.of(builder.aclActions(a));
      case AuditAction a -> Optional.of(builder.auditActions(a));
      case ClientQuotaAction a -> Optional.of(builder.clientQuotaActions(a));
    };
  }

  /**
   * Connector checks name {@code connect/connector}; the connect part is everything before the first slash.
   */
  private static Optional<AccessContextBuilder> connector(AccessContextBuilder builder, @Nullable String value,
                                                          ConnectorAction action) {
    int slash = value == null ? -1 : value.indexOf(ConnectorAction.CONNECTOR_RESOURCE_DELIMITER);
    if (slash <= 0 || slash == value.length() - 1) {
      return Optional.empty();
    }
    return Optional.of(builder.connectorActions(value.substring(0, slash), value.substring(slash + 1), action));
  }
}
