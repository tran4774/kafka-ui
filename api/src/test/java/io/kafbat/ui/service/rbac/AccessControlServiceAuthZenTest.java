package io.kafbat.ui.service.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.kafbat.ui.config.auth.RoleBasedAccessControlProperties;
import io.kafbat.ui.model.ClusterDTO;
import io.kafbat.ui.model.ConnectDTO;
import io.kafbat.ui.model.InternalTopic;
import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.DefaultRole;
import io.kafbat.ui.model.rbac.Role;
import io.kafbat.ui.model.rbac.permission.ConnectAction;
import io.kafbat.ui.model.rbac.permission.ConnectorAction;
import io.kafbat.ui.model.rbac.permission.ConsumerGroupAction;
import io.kafbat.ui.model.rbac.permission.SchemaAction;
import io.kafbat.ui.model.rbac.permission.TopicAction;
import io.kafbat.ui.service.rbac.authzen.AuthZenAccessEvaluator;
import io.kafbat.ui.service.rbac.authzen.AuthZenPdpException;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.access.AccessDeniedException;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class AccessControlServiceAuthZenTest {

  private static final String CLUSTER = "local";
  private static final String YAML_IGNORED_WARNING =
      "rbac.roles / rbac.default-role are ignored because rbac.authzen.enabled=true";

  private AuthZenAccessEvaluator evaluator;
  private RoleBasedAccessControlProperties properties;
  private MockEnvironment environment;
  private Logger serviceLogger;
  private ListAppender<ILoggingEvent> logAppender;

  @BeforeEach
  void setUp() {
    evaluator = mock(AuthZenAccessEvaluator.class);
    properties = mock(RoleBasedAccessControlProperties.class);
    environment = new MockEnvironment().withProperty("auth.type", "OAUTH2");

    serviceLogger = (Logger) LoggerFactory.getLogger(AccessControlService.class);
    logAppender = new ListAppender<>();
    logAppender.start();
    serviceLogger.addAppender(logAppender);
  }

  @AfterEach
  void tearDown() {
    serviceLogger.detachAppender(logAppender);
    logAppender.stop();
  }

  @ParameterizedTest
  @NullSource
  @ValueSource(strings = {"", "  ", "DISABLED", "disabled", "Disabled"})
  @DisplayName("CFG-11: startup fails when AuthZEN is enabled but auth is missing or DISABLED")
  void shouldFailStartupWhenAuthDisabled(String authType) {
    var env = new MockEnvironment();
    if (authType != null) {
      env.setProperty("auth.type", authType);
    }
    var service = new AccessControlService(properties, env, Optional.of(evaluator));

    assertThatThrownBy(service::init)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("rbac.authzen requires authentication (auth.type must not be DISABLED)");
    assertThat(service.isAuthZenEnabled()).isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"OAUTH2", "LDAP", "LOGIN_FORM"})
  @DisplayName("CFG-14: startup succeeds for every authentication type except DISABLED")
  void shouldStartWithAuthenticatedAuthTypes(String authType) {
    environment.setProperty("auth.type", authType);
    var service = new AccessControlService(properties, environment, Optional.of(evaluator));

    service.init();

    assertThat(service.isAuthZenEnabled()).isTrue();
  }

  @Test
  @DisplayName("CFG-12 / ACS-01 / ACS-04: YAML roles are ignored with a single WARN and never grant access")
  void shouldIgnoreYamlRolesAndWarn() {
    when(properties.getRoles()).thenReturn(List.of(new Role()));
    when(properties.getDefaultRole()).thenReturn(new DefaultRole());
    when(evaluator.isAccessible(any())).thenReturn(Mono.just(false));
    var service = initService();

    assertThat(service.isRbacEnabled()).isFalse();
    assertThat(service.isAuthZenEnabled()).isTrue();
    assertThat(service.isAccessControlEnabled()).isTrue();
    assertThat(service.getOauthExtractors()).isEmpty();

    List<ILoggingEvent> warnings = logAppender.list.stream()
        .filter(event -> event.getLevel() == Level.WARN)
        .toList();
    assertThat(warnings).hasSize(1);
    assertThat(warnings.get(0).getFormattedMessage()).isEqualTo(YAML_IGNORED_WARNING);

    StepVerifier.create(service.validateAccess(deleteTopicContext()))
        .expectErrorSatisfies(e -> assertThat(e)
            .isInstanceOf(AccessDeniedException.class)
            .hasMessage("Access denied"))
        .verify();
  }

  @Test
  @DisplayName("CFG-12: no WARN when no YAML roles and no default role are configured")
  void shouldNotWarnWhenNoYamlRolesConfigured() {
    var service = initService();

    assertThat(service.isAuthZenEnabled()).isTrue();
    assertThat(logAppender.list).noneMatch(event -> event.getLevel() == Level.WARN);
  }

  @Test
  @DisplayName("CFG-12: default role alone is enough to trigger the WARN")
  void shouldWarnWhenOnlyDefaultRoleConfigured() {
    when(properties.getDefaultRole()).thenReturn(new DefaultRole());
    initService();

    assertThat(logAppender.list)
        .filteredOn(event -> event.getLevel() == Level.WARN)
        .extracting(ILoggingEvent::getFormattedMessage)
        .containsExactly(YAML_IGNORED_WARNING);
  }

  @Test
  @DisplayName("ACS-02: PDP deny becomes AccessDeniedException(\"Access denied\"), not AuthZenPdpException")
  void shouldThrowAccessDeniedWhenPdpDenies() {
    var context = deleteTopicContext();
    when(evaluator.isAccessible(context)).thenReturn(Mono.just(false));
    var service = initService();

    StepVerifier.create(service.validateAccess(context))
        .expectErrorSatisfies(e -> {
          assertThat(e).isInstanceOf(AccessDeniedException.class).hasMessage("Access denied");
          assertThat(e).isNotInstanceOf(AuthZenPdpException.class);
        })
        .verify();
    verify(evaluator).isAccessible(context);
  }

  @Test
  @DisplayName("ACS-02: PDP permit completes validateAccess")
  void shouldCompleteWhenPdpPermits() {
    var context = deleteTopicContext();
    when(evaluator.isAccessible(context)).thenReturn(Mono.just(true));
    var service = initService();

    StepVerifier.create(service.validateAccess(context))
        .verifyComplete();
  }

  @Test
  @DisplayName("ACS-03: PDP failure surfaces unchanged as AuthZenPdpException (an AccessDeniedException)")
  void shouldSurfacePdpErrorAsAccessDenied() {
    var pdpFailure = new AuthZenPdpException();
    when(evaluator.isAccessible(any())).thenReturn(Mono.error(pdpFailure));
    var service = initService();

    StepVerifier.create(service.validateAccess(deleteTopicContext()))
        .expectErrorSatisfies(e -> {
          assertThat(e).isSameAs(pdpFailure);
          assertThat(e).isInstanceOf(AuthZenPdpException.class).isInstanceOf(AccessDeniedException.class);
        })
        .verify();
  }

  @Test
  @DisplayName("ACS-07: YAML roles and default role are hidden in AuthZEN mode")
  void shouldHideYamlRoles() {
    when(properties.getRoles()).thenReturn(List.of(new Role()));
    when(properties.getDefaultRole()).thenReturn(new DefaultRole());
    var service = initService();

    assertThat(service.getDefaultRole()).isNull();
    assertThat(service.getRoles()).isEmpty();
  }

  @Test
  @DisplayName("ACS-13: without an evaluator the YAML behaviour is unchanged and auth.type is not enforced")
  void shouldKeepYamlBehaviourWhenEvaluatorAbsent() {
    when(properties.getRoles()).thenReturn(List.of(new Role()));
    var service = new AccessControlService(properties, new MockEnvironment(), Optional.empty());

    service.init();

    assertThat(service.isAuthZenEnabled()).isFalse();
    assertThat(service.isRbacEnabled()).isTrue();
    assertThat(service.isAccessControlEnabled()).isTrue();
    assertThat(service.getRoles()).hasSize(1);
    assertThat(logAppender.list).noneMatch(event -> YAML_IGNORED_WARNING.equals(event.getFormattedMessage()));
  }

  @Test
  @DisplayName("ACS-13: without an evaluator and without roles everything is allowed")
  void shouldAllowEverythingWhenNeitherYamlNorAuthZenConfigured() {
    var service = new AccessControlService(properties, new MockEnvironment(), Optional.empty());
    service.init();

    assertThat(service.isAuthZenEnabled()).isFalse();
    assertThat(service.isRbacEnabled()).isFalse();
    assertThat(service.isAccessControlEnabled()).isFalse();
    StepVerifier.create(service.validateAccess(deleteTopicContext())).verifyComplete();
  }

  @Test
  @DisplayName("ACS: isClusterAccessible delegates to the evaluator with a cluster-only context")
  void shouldDelegateClusterAccessToEvaluator() {
    var expected = AccessContext.builder().cluster(CLUSTER).build();
    when(evaluator.isAccessible(expected)).thenReturn(Mono.just(true));
    var service = initService();

    StepVerifier.create(service.isClusterAccessible(new ClusterDTO().name(CLUSTER)))
        .expectNext(true)
        .verifyComplete();
    verify(evaluator).isAccessible(expected);
  }

  @Test
  @DisplayName("ACS: filterViewableTopics delegates to evaluator.filter with topic VIEW contexts")
  @SuppressWarnings("unchecked")
  void shouldDelegateTopicFilteringToEvaluator() {
    var orders = InternalTopic.builder().name("orders").build();
    var payments = InternalTopic.builder().name("payments").build();
    when(evaluator.filter(anyList(), any())).thenReturn(Mono.just(List.of(payments)));
    var service = initService();

    StepVerifier.create(service.filterViewableTopics(List.of(orders, payments), CLUSTER))
        .expectNext(List.of(payments))
        .verifyComplete();

    ArgumentCaptor<Function<InternalTopic, AccessContext>> mapper = ArgumentCaptor.forClass(Function.class);
    verify(evaluator).filter(eq(List.of(orders, payments)), mapper.capture());
    assertThat(mapper.getValue().apply(orders)).isEqualTo(
        AccessContext.builder().cluster(CLUSTER).topicActions("orders", TopicAction.VIEW).build());
  }

  @Test
  @DisplayName("ACS-08 (AuthZEN): filterAccessible delegates the whole list to evaluator.filter in one call")
  @SuppressWarnings("unchecked")
  void shouldDelegateBulkFilteringToEvaluator() {
    when(evaluator.filter(anyList(), any())).thenReturn(Mono.just(List.of("group-2")));
    var service = initService();

    StepVerifier.create(service.filterAccessible(List.of("group-1", "group-2"), group -> AccessContext.builder()
            .cluster(CLUSTER)
            .consumerGroupActions(group, ConsumerGroupAction.VIEW)
            .build()))
        .expectNext(List.of("group-2"))
        .verifyComplete();

    ArgumentCaptor<Function<String, AccessContext>> mapper = ArgumentCaptor.forClass(Function.class);
    verify(evaluator, times(1)).filter(eq(List.of("group-1", "group-2")), mapper.capture());
    assertThat(mapper.getValue().apply("group-1")).isEqualTo(AccessContext.builder()
        .cluster(CLUSTER).consumerGroupActions("group-1", ConsumerGroupAction.VIEW).build());
    verify(evaluator, never()).isAccessible(any());
  }

  @Test
  @DisplayName("ACS: filterAccessible with an empty list never calls the PDP")
  void shouldNotCallEvaluatorForEmptyList() {
    var service = initService();

    StepVerifier.create(service.filterAccessible(List.<String>of(), group -> AccessContext.builder().build()))
        .expectNext(List.of())
        .verifyComplete();

    verify(evaluator, never()).filter(anyList(), any());
    verify(evaluator, never()).isAccessible(any());
  }

  @Test
  @DisplayName("ACS: filterAccessible surfaces a PDP failure unchanged")
  void shouldSurfacePdpFailureFromBulkFiltering() {
    var pdpFailure = new AuthZenPdpException();
    when(evaluator.filter(anyList(), any())).thenReturn(Mono.error(pdpFailure));
    var service = initService();

    StepVerifier.create(service.filterAccessible(List.of("group-1"), group -> AccessContext.builder().build()))
        .expectErrorSatisfies(e -> assertThat(e).isSameAs(pdpFailure))
        .verify();
  }

  @Test
  @DisplayName("ACS-08 (AuthZEN): filterViewableConnects delegates to evaluator.filter with connect VIEW contexts")
  @SuppressWarnings("unchecked")
  void shouldDelegateConnectFilteringToEvaluator() {
    var con = new ConnectDTO().name("con");
    var other = new ConnectDTO().name("other");
    when(evaluator.filter(anyList(), any())).thenReturn(Mono.just(List.of(con)));
    var service = initService();

    StepVerifier.create(service.filterViewableConnects(List.of(con, other), ConnectDTO::getName, CLUSTER))
        .expectNext(List.of(con))
        .verifyComplete();

    ArgumentCaptor<Function<ConnectDTO, AccessContext>> mapper = ArgumentCaptor.forClass(Function.class);
    verify(evaluator).filter(eq(List.of(con, other)), mapper.capture());
    assertThat(mapper.getValue().apply(other)).isEqualTo(
        AccessContext.builder().cluster(CLUSTER).connectActions("other", ConnectAction.VIEW).build());
  }

  @Test
  @DisplayName("ACS: isConnectAccessible delegates to the evaluator with connect VIEW and no connector fallback")
  void shouldDelegateConnectAccessToEvaluator() {
    var expected = AccessContext.builder().cluster(CLUSTER).connectActions("con", ConnectAction.VIEW).build();
    when(evaluator.isAccessible(expected)).thenReturn(Mono.just(false));
    var service = initService();

    StepVerifier.create(service.isConnectAccessible("con", CLUSTER))
        .expectNext(false)
        .verifyComplete();
    verify(evaluator).isAccessible(expected);
  }

  @Test
  @DisplayName("ACS: isConsumerGroupAccessible delegates to the evaluator")
  void shouldDelegateConsumerGroupAccessToEvaluator() {
    var expected = AccessContext.builder()
        .cluster(CLUSTER).consumerGroupActions("group-1", ConsumerGroupAction.VIEW).build();
    when(evaluator.isAccessible(expected)).thenReturn(Mono.just(true));
    var service = initService();

    StepVerifier.create(service.isConsumerGroupAccessible("group-1", CLUSTER))
        .expectNext(true)
        .verifyComplete();
    verify(evaluator).isAccessible(expected);
  }

  @Test
  @DisplayName("ACS: isSchemaAccessible delegates to the evaluator")
  void shouldDelegateSchemaAccessToEvaluator() {
    var expected = AccessContext.builder().cluster(CLUSTER).schemaActions("subject", SchemaAction.VIEW).build();
    when(evaluator.isAccessible(expected)).thenReturn(Mono.just(true));
    var service = initService();

    StepVerifier.create(service.isSchemaAccessible("subject", CLUSTER))
        .expectNext(true)
        .verifyComplete();
  }

  @Test
  @DisplayName("ACS: isConnectorAccessible delegates to the evaluator")
  void shouldDelegateConnectorAccessToEvaluator() {
    var expected = AccessContext.builder()
        .cluster(CLUSTER).connectorActions("con", "connector-1", ConnectorAction.VIEW).build();
    when(evaluator.isAccessible(expected)).thenReturn(Mono.just(false));
    var service = initService();

    StepVerifier.create(service.isConnectorAccessible("con", "connector-1", CLUSTER))
        .expectNext(false)
        .verifyComplete();
  }

  @Test
  @DisplayName("ACS: AuthZEN mode never consults the YAML properties for decisions")
  void shouldNotConsultYamlRolesForDecisions() {
    when(evaluator.isAccessible(any())).thenReturn(Mono.just(true));
    var service = initService();
    clearInvocations(properties);

    StepVerifier.create(service.isConnectAccessible("con", CLUSTER)).expectNext(true).verifyComplete();
    StepVerifier.create(service.isClusterAccessible(new ClusterDTO().name(CLUSTER)))
        .expectNext(true)
        .verifyComplete();

    verify(properties, never()).getRoles();
    verify(properties, never()).getDefaultRole();
  }

  private AccessControlService initService() {
    var service = new AccessControlService(properties, environment, Optional.of(evaluator));
    service.init();
    return service;
  }

  private static AccessContext deleteTopicContext() {
    return AccessContext.builder().cluster(CLUSTER).topicActions("orders", TopicAction.DELETE).build();
  }
}
