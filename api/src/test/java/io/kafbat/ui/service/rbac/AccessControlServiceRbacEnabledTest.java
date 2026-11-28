package io.kafbat.ui.service.rbac;

import static io.kafbat.ui.service.rbac.MockedRbacUtils.ADMIN_ROLE;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.CONNECT_NAME;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.CONSUMER_GROUP_NAME;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.DEV_CLUSTER;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.DEV_ROLE;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.PROD_CLUSTER;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.SCHEMA_NAME;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.TOPIC_NAME;
import static io.kafbat.ui.service.rbac.MockedRbacUtils.getAccessContext;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.kafbat.ui.AbstractIntegrationTest;
import io.kafbat.ui.config.auth.RbacUser;
import io.kafbat.ui.config.auth.RoleBasedAccessControlProperties;
import io.kafbat.ui.model.ClusterDTO;
import io.kafbat.ui.model.ConnectDTO;
import io.kafbat.ui.model.InternalTopic;
import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.Permission;
import io.kafbat.ui.model.rbac.Resource;
import io.kafbat.ui.model.rbac.Role;
import io.kafbat.ui.model.rbac.Subject;
import io.kafbat.ui.model.rbac.permission.ConnectAction;
import io.kafbat.ui.model.rbac.permission.ConnectorAction;
import io.kafbat.ui.model.rbac.permission.ConsumerGroupAction;
import io.kafbat.ui.model.rbac.permission.SchemaAction;
import io.kafbat.ui.model.rbac.provider.Provider;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.util.ReflectionTestUtils;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * Test cases for AccessControlService when RBAC is enabled.
 */
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class AccessControlServiceRbacEnabledTest extends AbstractIntegrationTest {

  @Autowired
  AccessControlService accessControlService;

  @Mock
  SecurityContext securityContext;

  @Mock
  Authentication authentication;

  @Mock
  RbacUser user;

  @BeforeEach
  void setUp() {
    MockitoAnnotations.openMocks(this);
    // Mock roles
    List<Role> roles = List.of(
        MockedRbacUtils.getAdminRole(),
        MockedRbacUtils.getDevRole()
    );
    RoleBasedAccessControlProperties properties = mock();
    when(properties.getRoles()).thenReturn(roles);

    ReflectionTestUtils.setField(accessControlService, "properties", properties);
    ReflectionTestUtils.setField(accessControlService, "rbacEnabled", true);

    // Mock security context
    when(securityContext.getAuthentication()).thenReturn(authentication);
    when(authentication.getPrincipal()).thenReturn(user);
  }

  public void withSecurityContext(Runnable runnable) {
    try (MockedStatic<ReactiveSecurityContextHolder> ctxHolder = Mockito.mockStatic(
        ReactiveSecurityContextHolder.class)) {
      // Mock static method to get security context
      ctxHolder.when(ReactiveSecurityContextHolder::getContext).thenReturn(Mono.just(securityContext));
      runnable.run();
    }
  }

  @Test
  void validateAccess() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(ADMIN_ROLE));
      AccessContext context = getAccessContext(PROD_CLUSTER, true);
      Mono<Void> validateAccessMono = accessControlService.validateAccess(context);
      StepVerifier.create(validateAccessMono)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void validateAccess_deniedCluster() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      AccessContext context = getAccessContext(PROD_CLUSTER, true);
      Mono<Void> validateAccessMono = accessControlService.validateAccess(context);
      StepVerifier.create(validateAccessMono)
          .expectErrorMatches(e -> e instanceof AccessDeniedException)
          .verify();
    });
  }

  @Test
  void validateAccess_deniedResourceNotAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(ADMIN_ROLE));
      AccessContext context = getAccessContext(PROD_CLUSTER, false);
      Mono<Void> validateAccessMono = accessControlService.validateAccess(context);
      StepVerifier.create(validateAccessMono)
          .expectErrorMatches(e -> e instanceof AccessDeniedException)
          .verify();
    });
  }

  @Test
  void validateAccess_deniedPrincipalWithoutGroupMapping() {
    withSecurityContext(() -> {
      when(authentication.getPrincipal()).thenReturn(new Object());
      AccessContext context = getAccessContext(PROD_CLUSTER, true);
      Mono<Void> validateAccessMono = accessControlService.validateAccess(context);
      StepVerifier.create(validateAccessMono)
          .expectErrorMatches(e -> e instanceof AccessDeniedException)
          .verify();
    });
  }

  @Test
  void validateAccess_deniedNoSecurityContext() {
    AccessContext context = getAccessContext(PROD_CLUSTER, true);
    Mono<Void> validateAccessMono = accessControlService.validateAccess(context);
    StepVerifier.create(validateAccessMono)
        .expectErrorMatches(e -> e instanceof AccessDeniedException)
        .verify();
  }

  @Test
  void isClusterAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(ADMIN_ROLE));
      ClusterDTO clusterDto = new ClusterDTO();
      clusterDto.setName(PROD_CLUSTER);
      Mono<Boolean> clusterAccessibleMono = accessControlService.isClusterAccessible(clusterDto);
      StepVerifier.create(clusterAccessibleMono)
          .expectNext(true)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isClusterAccessible_deniedCluster() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      ClusterDTO clusterDto = new ClusterDTO();
      clusterDto.setName(PROD_CLUSTER);
      Mono<Boolean> clusterAccessibleMono = accessControlService.isClusterAccessible(clusterDto);
      StepVerifier.create(clusterAccessibleMono)
          .expectNext(false)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void filterViewableTopics() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      List<InternalTopic> topics = List.of(
          InternalTopic.builder()
              .name(TOPIC_NAME)
              .build()
      );
      Mono<List<InternalTopic>> filterTopicsMono = accessControlService.filterViewableTopics(topics, DEV_CLUSTER);
      StepVerifier.create(filterTopicsMono)
          .expectNextMatches(responseTopics -> responseTopics.stream().anyMatch(t -> t.getName().equals(TOPIC_NAME)))
          .expectComplete()
          .verify();
    });
  }

  @Test
  void filterViewableTopics_notAccessibleTopic() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      List<InternalTopic> topics = List.of(
          InternalTopic.builder()
              .name("some other topic")
              .build()
      );
      Mono<List<InternalTopic>> filterTopicsMono = accessControlService.filterViewableTopics(topics, DEV_CLUSTER);
      StepVerifier.create(filterTopicsMono)
          .expectNextMatches(List::isEmpty)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isConsumerGroupAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isConsumerGroupAccessible(CONSUMER_GROUP_NAME, DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(true)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isConsumerGroupAccessible_notAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isConsumerGroupAccessible("SOME OTHER CONSUMER", DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(false)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isSchemaAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isSchemaAccessible(SCHEMA_NAME, DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(true)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isSchemaAccessible_notAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isSchemaAccessible("SOME OTHER SCHEMA", DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(false)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isConnectAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isConnectAccessible(CONNECT_NAME, DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(true)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isConnectAccessible_notAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isConnectAccessible("SOME OTHER CONNECT", DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(false)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isConnectAccessible_connectDto() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      ConnectDTO connectDto = new ConnectDTO()
          .name(CONNECT_NAME);
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isConnectAccessible(connectDto, DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(true)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void isConnectAccessible_connectDto_notAccessible() {
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of(DEV_ROLE));
      ConnectDTO connectDto = new ConnectDTO()
          .name("SOME OTHER CONNECT");
      Mono<Boolean> consumerGroupAccessibleMono =
          accessControlService.isConnectAccessible(connectDto, DEV_CLUSTER);
      StepVerifier.create(consumerGroupAccessibleMono)
          .expectNext(false)
          .expectComplete()
          .verify();
    });
  }

  @Test
  void filterAccessibleMatchesPerItemSemantics() {
    useRoles(roleWith("viewer", Resource.CONSUMER, ConsumerGroupAction.VIEW.name(), "public-.*"));
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of("viewer"));
      List<String> groups = List.of("public-b", "private-x", "public-a", "other");

      Mono<List<String>> bulk = accessControlService.filterAccessible(groups, group -> AccessContext.builder()
          .cluster(DEV_CLUSTER)
          .consumerGroupActions(group, ConsumerGroupAction.VIEW)
          .build());
      Mono<List<String>> perItem = Flux.fromIterable(groups)
          .filterWhen(group -> accessControlService.isConsumerGroupAccessible(group, DEV_CLUSTER))
          .collectList();

      StepVerifier.create(Mono.zip(bulk, perItem))
          .assertNext(results -> {
            assertThat(results.getT1()).containsExactly("public-b", "public-a");
            assertThat(results.getT1()).isEqualTo(results.getT2());
          })
          .verifyComplete();
    });
  }

  @Test
  void filterAccessibleMatchesPerItemSemanticsForSchemas() {
    useRoles(roleWith("viewer", Resource.SCHEMA, SchemaAction.VIEW.name(), "public-.*"));
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of("viewer"));
      List<String> subjects = List.of("private-x", "public-b", "public-a");

      Mono<List<String>> bulk = accessControlService.filterAccessible(subjects, subject -> AccessContext.builder()
          .cluster(DEV_CLUSTER)
          .schemaActions(subject, SchemaAction.VIEW)
          .build());
      Mono<List<String>> perItem = Flux.fromIterable(subjects)
          .filterWhen(subject -> accessControlService.isSchemaAccessible(subject, DEV_CLUSTER))
          .collectList();

      StepVerifier.create(Mono.zip(bulk, perItem))
          .assertNext(results -> {
            assertThat(results.getT1()).containsExactly("public-b", "public-a");
            assertThat(results.getT1()).isEqualTo(results.getT2());
          })
          .verifyComplete();
    });
  }

  @Test
  void filterAccessibleDropsEverythingOnInaccessibleCluster() {
    useRoles(roleWith("viewer", Resource.CONSUMER, ConsumerGroupAction.VIEW.name(), "public-.*"));
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of("viewer"));

      StepVerifier.create(accessControlService.filterAccessible(List.of("public-a"), group -> AccessContext.builder()
              .cluster(PROD_CLUSTER)
              .consumerGroupActions(group, ConsumerGroupAction.VIEW)
              .build()))
          .expectNext(List.of())
          .verifyComplete();
    });
  }

  @Test
  void filterViewableConnectsShowsConnectForConnectorPermission() {
    useRoles(roleWith("viewer", Resource.CONNECTOR, ConnectorAction.VIEW.name(),
        "con" + ConnectorAction.CONNECTOR_RESOURCE_DELIMITER + ".*"));
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of("viewer"));
      ConnectDTO con = new ConnectDTO().name("con");
      ConnectDTO other = new ConnectDTO().name("other");

      Mono<List<ConnectDTO>> bulk =
          accessControlService.filterViewableConnects(List.of(con, other), ConnectDTO::getName, DEV_CLUSTER);
      Mono<List<ConnectDTO>> perItem = Flux.just(con, other)
          .filterWhen(connect -> accessControlService.isConnectAccessible(connect, DEV_CLUSTER))
          .collectList();

      StepVerifier.create(Mono.zip(bulk, perItem))
          .assertNext(results -> {
            assertThat(results.getT1()).containsExactly(con);
            assertThat(results.getT1()).isEqualTo(results.getT2());
          })
          .verifyComplete();
    });
  }

  @Test
  void filterViewableConnectsShowsConnectWithDirectConnectPermission() {
    useRoles(roleWith("viewer", Resource.CONNECT, ConnectAction.VIEW.name(), "con"));
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of("viewer"));
      ConnectDTO con = new ConnectDTO().name("con");
      ConnectDTO other = new ConnectDTO().name("other");

      StepVerifier.create(
              accessControlService.filterViewableConnects(List.of(other, con), ConnectDTO::getName, DEV_CLUSTER))
          .expectNext(List.of(con))
          .verifyComplete();
    });
  }

  @Test
  void filterAccessibleKeepsConnectorFallback() {
    useRoles(roleWith("viewer", Resource.CONNECT, ConnectAction.VIEW.name(), "con"));
    withSecurityContext(() -> {
      when(user.groups()).thenReturn(List.of("viewer"));
      List<String> connectors = List.of("connector-b", "connector-a");

      StepVerifier.create(accessControlService.filterAccessible(connectors, connector -> AccessContext.builder()
              .cluster(DEV_CLUSTER)
              .connectorActions("con", connector, ConnectorAction.VIEW)
              .build()))
          .expectNext(connectors)
          .verifyComplete();
      StepVerifier.create(accessControlService.filterAccessible(connectors, connector -> AccessContext.builder()
              .cluster(DEV_CLUSTER)
              .connectorActions("other", connector, ConnectorAction.VIEW)
              .build()))
          .expectNext(List.of())
          .verifyComplete();
    });
  }

  @Test
  void filterAccessibleEmptyWithoutUser() {
    List<String> groups = List.of("group-a", CONSUMER_GROUP_NAME);

    StepVerifier.create(accessControlService.filterAccessible(groups, group -> AccessContext.builder()
            .cluster(DEV_CLUSTER)
            .consumerGroupActions(group, ConsumerGroupAction.VIEW)
            .build()))
        .expectNext(List.of())
        .verifyComplete();
  }

  @Test
  void filterAccessibleEmptyWhenPrincipalIsNotRbacUser() {
    withSecurityContext(() -> {
      when(authentication.getPrincipal()).thenReturn(new Object());

      StepVerifier.create(accessControlService.filterAccessible(List.of(CONSUMER_GROUP_NAME), group ->
              AccessContext.builder()
                  .cluster(DEV_CLUSTER)
                  .consumerGroupActions(group, ConsumerGroupAction.VIEW)
                  .build()))
          .expectNext(List.of())
          .verifyComplete();
      StepVerifier.create(accessControlService.filterViewableConnects(
              List.of(new ConnectDTO().name(CONNECT_NAME)), ConnectDTO::getName, DEV_CLUSTER))
          .expectNext(List.of())
          .verifyComplete();
    });
  }

  @Test
  void filterAccessibleReturnsEmptyListForEmptyInput() {
    StepVerifier.create(accessControlService.filterAccessible(List.<String>of(), group -> AccessContext.builder()
            .cluster(DEV_CLUSTER)
            .build()))
        .expectNext(List.of())
        .verifyComplete();
  }

  @Test
  void testGetRoles() {
    List<Role> roles = accessControlService.getRoles();
    assertThat(roles).hasSize(2)
        .anyMatch(role -> role.getName().equals(DEV_ROLE))
        .anyMatch(role -> role.getName().equals(ADMIN_ROLE));
  }

  private void useRoles(Role... roles) {
    RoleBasedAccessControlProperties properties = mock();
    when(properties.getRoles()).thenReturn(List.of(roles));
    ReflectionTestUtils.setField(accessControlService, "properties", properties);
  }

  private static Role roleWith(String name, Resource resource, String action, String value) {
    Role role = new Role();
    role.setName(name);
    role.setClusters(List.of(DEV_CLUSTER));
    Subject subject = new Subject();
    subject.setType("group");
    subject.setProvider(Provider.LDAP);
    subject.setValue("kafbat.group");
    role.setSubjects(List.of(subject));
    Permission permission = new Permission();
    permission.setResource(resource.name());
    permission.setActions(List.of(action));
    permission.setValue(value);
    role.setPermissions(List.of(permission));
    role.validate();
    return role;
  }

}
