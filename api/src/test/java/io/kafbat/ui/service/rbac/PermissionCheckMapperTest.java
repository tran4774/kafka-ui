package io.kafbat.ui.service.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.kafbat.ui.model.ActionDTO;
import io.kafbat.ui.model.KafkaCluster;
import io.kafbat.ui.model.PermissionCheckDTO;
import io.kafbat.ui.model.ResourceTypeDTO;
import io.kafbat.ui.model.rbac.AccessContext;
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
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class PermissionCheckMapperTest {

  private PermissionCheckMapper mapper;

  @BeforeEach
  void setUp() {
    ClustersStorage clustersStorage = mock(ClustersStorage.class);
    when(clustersStorage.getClusterByName(anyString())).thenReturn(Optional.empty());
    when(clustersStorage.getClusterByName("local"))
        .thenReturn(Optional.of(KafkaCluster.builder().name("local").build()));
    mapper = new PermissionCheckMapper(clustersStorage);
  }

  static Stream<Arguments> validChecks() {
    return Stream.of(
        Arguments.of(ResourceTypeDTO.TOPIC, ActionDTO.MESSAGES_READ, "orders", Resource.TOPIC, "orders",
            TopicAction.MESSAGES_READ),
        Arguments.of(ResourceTypeDTO.TOPIC, ActionDTO.CREATE, null, Resource.TOPIC, null, TopicAction.CREATE),
        Arguments.of(ResourceTypeDTO.CONSUMER, ActionDTO.RESET_OFFSETS, "g1", Resource.CONSUMER, "g1",
            ConsumerGroupAction.RESET_OFFSETS),
        Arguments.of(ResourceTypeDTO.SCHEMA, ActionDTO.EDIT, "subj", Resource.SCHEMA, "subj", SchemaAction.EDIT),
        Arguments.of(ResourceTypeDTO.CONNECT, ActionDTO.VIEW, "con", Resource.CONNECT, "con", ConnectAction.VIEW),
        Arguments.of(ResourceTypeDTO.KSQL, ActionDTO.EXECUTE, "ignored", Resource.KSQL, null, KsqlAction.EXECUTE),
        Arguments.of(ResourceTypeDTO.CLIENT_QUOTAS, ActionDTO.EDIT, null, Resource.CLIENT_QUOTAS, null,
            ClientQuotaAction.EDIT),
        Arguments.of(ResourceTypeDTO.CLUSTERCONFIG, ActionDTO.VIEW, null, Resource.CLUSTERCONFIG, null,
            ClusterConfigAction.VIEW),
        Arguments.of(ResourceTypeDTO.ACL, ActionDTO.EDIT, null, Resource.ACL, null,
            AclAction.EDIT),
        Arguments.of(ResourceTypeDTO.AUDIT, ActionDTO.VIEW, null, Resource.AUDIT, null,
            AuditAction.VIEW)
    );
  }

  @ParameterizedTest(name = "{0} {1} value={2}")
  @MethodSource("validChecks")
  @DisplayName("mapping: a valid check becomes the access context of the matching operation")
  void shouldMapValidCheckToOperationContext(ResourceTypeDTO type, ActionDTO action, String value,
                                             Resource expectedType, String expectedName, Object expectedAction) {
    AccessContext ctx = mapper.toAccessContext(check("local", type, action, value)).orElseThrow();

    assertThat(ctx.cluster()).isEqualTo("local");
    assertThat(ctx.accessedResources()).singleElement().satisfies(access -> {
      assertThat(access.resourceType()).isEqualTo(expectedType);
      assertThat(access.resourceId()).isEqualTo(expectedName);
      assertThat(actionsOf(access)).containsExactly((PermissibleAction) expectedAction);
    });
  }

  @Test
  @DisplayName("mapping: a connector value is split into connect and connector at the first slash")
  void shouldSplitConnectorValue() {
    AccessContext ctx = mapper.toAccessContext(
        check("local", ResourceTypeDTO.CONNECTOR, ActionDTO.OPERATE, "con/c1/x")).orElseThrow();

    assertThat(ctx.accessedResources()).singleElement().satisfies(access -> {
      assertThat(access.resourceType()).isEqualTo(Resource.CONNECTOR);
      assertThat(access.resourceId()).isEqualTo("con/c1/x");
      assertThat(actionsOf(access)).containsExactly(ConnectorAction.OPERATE);
    });
  }

  @Test
  @DisplayName("EV-14: RESTART is the OPERATE alias of CONNECT")
  void shouldMapRestartAliasForConnect() {
    AccessContext ctx = mapper.toAccessContext(
        check("local", ResourceTypeDTO.CONNECT, ActionDTO.RESTART, "con")).orElseThrow();

    assertThat(actionsOf(ctx.accessedResources().getFirst())).containsExactly(ConnectAction.OPERATE);
  }

  @Test
  @DisplayName("EV-10: global compatibility change ignores any value")
  void shouldMapGlobalCompatibilityWithoutValue() {
    AccessContext ctx = mapper.toAccessContext(
        check("local", ResourceTypeDTO.SCHEMA, ActionDTO.MODIFY_GLOBAL_COMPATIBILITY, "subj")).orElseThrow();

    assertThat(ctx.accessedResources()).singleElement().satisfies(access -> {
      assertThat(access.resourceId()).isNull();
      assertThat(actionsOf(access)).containsExactly(SchemaAction.MODIFY_GLOBAL_COMPATIBILITY);
    });
  }

  @Test
  @DisplayName("EV-11: application config ignores the cluster")
  void shouldIgnoreClusterForApplicationConfig() {
    AccessContext ctx = mapper.toAccessContext(
        check("whatever", ResourceTypeDTO.APPLICATIONCONFIG, ActionDTO.EDIT, "x")).orElseThrow();

    assertThat(ctx.cluster()).isNull();
    assertThat(ctx.accessedResources()).singleElement().satisfies(access ->
        assertThat(actionsOf(access)).containsExactly(ApplicationConfigAction.EDIT));
  }

  @Test
  @DisplayName("EV-12: a blank value is a resource-type wide check")
  void shouldTreatBlankValueAsAbsent() {
    AccessContext ctx = mapper.toAccessContext(
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.CREATE, "  ")).orElseThrow();

    assertThat(ctx.accessedResources().getFirst().resourceId()).isNull();
  }

  static Stream<Arguments> invalidChecks() {
    return Stream.of(
        Arguments.of("action not applicable", check("local", ResourceTypeDTO.TOPIC, ActionDTO.EXECUTE, "t")),
        Arguments.of("ALL is not a check", check("local", ResourceTypeDTO.TOPIC, ActionDTO.ALL, "t")),
        Arguments.of("RESTART is not a connector action",
            check("local", ResourceTypeDTO.CONNECTOR, ActionDTO.RESTART, "con/c1")),
        Arguments.of("connector value without slash", check("local", ResourceTypeDTO.CONNECTOR, ActionDTO.VIEW, "c1")),
        Arguments.of("connector value without connector name",
            check("local", ResourceTypeDTO.CONNECTOR, ActionDTO.VIEW, "con/")),
        Arguments.of("connector without value", check("local", ResourceTypeDTO.CONNECTOR, ActionDTO.VIEW, null)),
        Arguments.of("missing cluster", check(null, ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "t")),
        Arguments.of("blank cluster", check(" ", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "t")),
        Arguments.of("unknown cluster", check("nope", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "t")),
        Arguments.of("missing resource", check("local", null, ActionDTO.VIEW, "t")),
        Arguments.of("missing action", check("local", ResourceTypeDTO.TOPIC, null, "t")),
        Arguments.of("value longer than 512 characters",
            check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "t".repeat(513)))
    );
  }

  @Test
  @DisplayName("EV-16: a value of 512 characters is still a check")
  void shouldAcceptValueAtLengthLimit() {
    AccessContext ctx = mapper.toAccessContext(
        check("local", ResourceTypeDTO.TOPIC, ActionDTO.VIEW, "t".repeat(512))).orElseThrow();

    assertThat(ctx.accessedResources().getFirst().resourceId()).isEqualTo("t".repeat(512));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("invalidChecks")
  @DisplayName("EV-06: an invalid check maps to nothing (denied)")
  void shouldRejectInvalidCheck(String reason, PermissionCheckDTO check) {
    assertThat(mapper.toAccessContext(check)).isEmpty();
  }

  @Test
  @DisplayName("EV-06: a null element maps to nothing (denied)")
  void shouldRejectNullCheck() {
    assertThat(mapper.toAccessContext(null)).isEmpty();
  }

  private static List<PermissibleAction> actionsOf(AccessContext.ResourceAccess access) {
    return List.copyOf(access.requestedActions());
  }

  private static PermissionCheckDTO check(String cluster, ResourceTypeDTO resource, ActionDTO action, String value) {
    return new PermissionCheckDTO().clusterName(cluster).resource(resource).action(action).value(value);
  }
}
