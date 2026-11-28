package io.kafbat.ui.service.rbac.authzen;

import static io.kafbat.ui.service.rbac.authzen.AuthZenModel.Action;
import static io.kafbat.ui.service.rbac.authzen.AuthZenModel.Resource;
import static org.assertj.core.api.Assertions.assertThat;

import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.permission.AclAction;
import io.kafbat.ui.model.rbac.permission.ApplicationConfigAction;
import io.kafbat.ui.model.rbac.permission.AuditAction;
import io.kafbat.ui.model.rbac.permission.ClientQuotaAction;
import io.kafbat.ui.model.rbac.permission.ClusterConfigAction;
import io.kafbat.ui.model.rbac.permission.ConnectAction;
import io.kafbat.ui.model.rbac.permission.ConnectorAction;
import io.kafbat.ui.model.rbac.permission.ConsumerGroupAction;
import io.kafbat.ui.model.rbac.permission.KsqlAction;
import io.kafbat.ui.model.rbac.permission.TopicAction;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class AuthZenRequestMapperTest {

  private static final String DEFAULT_TEMPLATE = "{cluster}/{name}";

  private final AuthZenRequestMapper mapper = mapperFor(DEFAULT_TEMPLATE);

  private static AuthZenRequestMapper mapperFor(String template) {
    return new AuthZenRequestMapper(ResourceIdTemplate.parse(template));
  }

  private static Check check(String type, String id, Map<String, Object> properties, String action) {
    return new Check(new Resource(type, id, properties), new Action(action));
  }

  private static Check clusterCheck(String cluster, String id) {
    return check("cluster", id, Map.of("cluster", cluster), "view");
  }

  @Test
  @DisplayName("MAP-01")
  void shouldMapTopicActionsWithClusterCheck() {
    AccessContext ctx = AccessContext.builder()
        .cluster("local")
        .topicActions("orders", TopicAction.VIEW, TopicAction.MESSAGES_READ)
        .build();

    assertThat(mapper.toChecks(ctx)).containsExactly(
        clusterCheck("local", "local"),
        check("topic", "local/orders", Map.of("cluster", "local", "name", "orders"), "view"),
        check("topic", "local/orders", Map.of("cluster", "local", "name", "orders"), "messages_read")
    );
  }

  @Test
  @DisplayName("MAP-02")
  void shouldMapConnectorWithoutFallback() {
    AccessContext ctx = AccessContext.builder()
        .cluster("local")
        .connectorActions("con", "c1", ConnectorAction.OPERATE)
        .build();

    assertThat(mapper.toChecks(ctx)).containsExactly(
        clusterCheck("local", "local"),
        check("connector", "local/con/c1",
            Map.of("cluster", "local", "name", "con/c1", "connect", "con", "connector", "c1"), "operate")
    );
  }

  @Test
  @DisplayName("MAP-02")
  void shouldSplitConnectorNameAtFirstDelimiterOnly() {
    AccessContext ctx = AccessContext.builder()
        .cluster("local")
        .connectorActions("con", "a/b", ConnectorAction.VIEW)
        .build();

    assertThat(mapper.toChecks(ctx)).last().isEqualTo(
        check("connector", "local/con/a/b",
            Map.of("cluster", "local", "name", "con/a/b", "connect", "con", "connector", "a/b"), "view"));
  }

  static Stream<Arguments> unnamedClusterResources() {
    return Stream.of(
        Arguments.of("MAP-03", AccessContext.builder().cluster("local")
            .clusterConfigActions(ClusterConfigAction.EDIT).build(), "clusterconfig", "edit"),
        Arguments.of("MAP-06", AccessContext.builder().cluster("local")
            .schemaGlobalCompatChange().build(), "schema", "modify_global_compatibility"),
        Arguments.of("MAP-08", AccessContext.builder().cluster("local")
            .ksqlActions(KsqlAction.EXECUTE).build(), "ksql", "execute"),
        Arguments.of("MAP-08", AccessContext.builder().cluster("local")
            .aclActions(AclAction.EDIT).build(), "acl", "edit"),
        Arguments.of("MAP-08", AccessContext.builder().cluster("local")
            .auditActions(AuditAction.VIEW).build(), "audit", "view"),
        Arguments.of("MAP-08", AccessContext.builder().cluster("local")
            .clientQuotaActions(ClientQuotaAction.VIEW).build(), "client_quotas", "view")
    );
  }

  @ParameterizedTest(name = "{0}: {2}/{3}")
  @MethodSource("unnamedClusterResources")
  void shouldMapUnnamedClusterResource(String id, AccessContext ctx, String type, String action) {
    assertThat(mapper.toChecks(ctx)).as(id).containsExactly(
        clusterCheck("local", "local"),
        check(type, "local", Map.of("cluster", "local"), action)
    );
  }

  @Test
  @DisplayName("MAP-04")
  void shouldMapApplicationConfigWithoutClusterCheck() {
    AccessContext ctx = AccessContext.builder()
        .applicationConfigActions(ApplicationConfigAction.EDIT)
        .build();

    assertThat(mapper.toChecks(ctx)).containsExactly(
        check("applicationconfig", "applicationconfig", Map.of(), "edit")
    );
  }

  @Test
  @DisplayName("MAP-05")
  void shouldMapClusterOnlyContext() {
    AccessContext ctx = AccessContext.builder().cluster("local").build();

    assertThat(mapper.toChecks(ctx)).containsExactly(clusterCheck("local", "local"));
  }

  @Test
  @DisplayName("MAP-07")
  void shouldMapMultipleResources() {
    AccessContext ctx = AccessContext.builder()
        .cluster("local")
        .consumerGroupActions("g", ConsumerGroupAction.RESET_OFFSETS)
        .topicActions("t", TopicAction.VIEW)
        .build();

    assertThat(mapper.toChecks(ctx)).containsExactly(
        clusterCheck("local", "local"),
        check("consumer", "local/g", Map.of("cluster", "local", "name", "g"), "reset_offsets"),
        check("topic", "local/t", Map.of("cluster", "local", "name", "t"), "view")
    );
  }

  @Test
  @DisplayName("MAP-09")
  void shouldReturnNoChecksForEmptyContext() {
    assertThat(mapper.toChecks(AccessContext.builder().build())).isEmpty();
  }

  @Test
  @DisplayName("MAP-10")
  void shouldMapConnect() {
    AccessContext ctx = AccessContext.builder()
        .cluster("local")
        .connectActions("con", ConnectAction.VIEW)
        .build();

    assertThat(mapper.toChecks(ctx)).containsExactly(
        clusterCheck("local", "local"),
        check("connect", "local/con", Map.of("cluster", "local", "name", "con"), "view")
    );
  }

  @Test
  void shouldRenderIdWithTypeAndClusterTemplate() {
    AuthZenRequestMapper typed = mapperFor("{type}:{cluster}");
    AccessContext ctx = AccessContext.builder()
        .cluster("local")
        .topicActions("orders", TopicAction.VIEW, TopicAction.MESSAGES_READ)
        .applicationConfigActions(ApplicationConfigAction.VIEW)
        .build();

    List<Check> checks = typed.toChecks(ctx);

    assertThat(checks).containsExactly(
        clusterCheck("local", "cluster:local"),
        check("topic", "topic:local", Map.of("cluster", "local", "name", "orders"), "view"),
        check("topic", "topic:local", Map.of("cluster", "local", "name", "orders"), "messages_read"),
        check("applicationconfig", "applicationconfig:local", Map.of("cluster", "local"), "view")
    );
  }

  @Test
  void shouldRenderIdWithTypeClusterAndNameTemplate() {
    AuthZenRequestMapper typed = mapperFor("{type}:{cluster}/{name}");
    AccessContext ctx = AccessContext.builder()
        .cluster("local")
        .connectorActions("con", "c1", ConnectorAction.VIEW)
        .clusterConfigActions(ClusterConfigAction.VIEW)
        .build();

    assertThat(typed.toChecks(ctx)).extracting(c -> c.resource().id()).containsExactly(
        "cluster:local",
        "connector:local/con/c1",
        "clusterconfig:local"
    );
  }

  @Test
  void shouldRenderApplicationConfigIdWithoutClusterUsingTypeTemplate() {
    AuthZenRequestMapper typed = mapperFor("{type}:{cluster}/{name}");
    AccessContext ctx = AccessContext.builder()
        .applicationConfigActions(ApplicationConfigAction.EDIT)
        .build();

    assertThat(typed.toChecks(ctx)).containsExactly(
        check("applicationconfig", "applicationconfig", Map.of(), "edit")
    );
  }
}
