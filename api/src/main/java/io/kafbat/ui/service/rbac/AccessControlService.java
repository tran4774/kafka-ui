package io.kafbat.ui.service.rbac;

import static io.kafbat.ui.model.AuthTypeDTO.DISABLED;
import static io.kafbat.ui.model.AuthTypeDTO.LOGIN_FORM;

import io.kafbat.ui.config.auth.AuthenticatedUser;
import io.kafbat.ui.config.auth.RbacUser;
import io.kafbat.ui.config.auth.RoleBasedAccessControlProperties;
import io.kafbat.ui.model.ClusterDTO;
import io.kafbat.ui.model.ConnectDTO;
import io.kafbat.ui.model.InternalTopic;
import io.kafbat.ui.model.rbac.AccessContext;
import io.kafbat.ui.model.rbac.DefaultRole;
import io.kafbat.ui.model.rbac.Permission;
import io.kafbat.ui.model.rbac.Resource;
import io.kafbat.ui.model.rbac.Role;
import io.kafbat.ui.model.rbac.Subject;
import io.kafbat.ui.model.rbac.permission.ConnectAction;
import io.kafbat.ui.model.rbac.permission.ConnectorAction;
import io.kafbat.ui.model.rbac.permission.ConsumerGroupAction;
import io.kafbat.ui.model.rbac.permission.SchemaAction;
import io.kafbat.ui.model.rbac.permission.TopicAction;
import io.kafbat.ui.service.rbac.authzen.AuthZenAccessEvaluator;
import io.kafbat.ui.service.rbac.extractor.CognitoAuthorityExtractor;
import io.kafbat.ui.service.rbac.extractor.GithubAuthorityExtractor;
import io.kafbat.ui.service.rbac.extractor.GoogleAuthorityExtractor;
import io.kafbat.ui.service.rbac.extractor.OauthAuthorityExtractor;
import io.kafbat.ui.service.rbac.extractor.ProviderAuthorityExtractor;
import jakarta.annotation.Nullable;
import jakarta.annotation.PostConstruct;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.collections.CollectionUtils;
import org.apache.commons.lang3.StringUtils;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.core.env.Environment;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.stereotype.Service;
import org.springframework.util.Assert;
import reactor.core.publisher.Mono;

@Service
@EnableConfigurationProperties(RoleBasedAccessControlProperties.class)
@Slf4j
public class AccessControlService {

  private static final String ACCESS_DENIED = "Access denied";

  private final RoleBasedAccessControlProperties properties;
  private final Environment environment;
  @Nullable
  private final AuthZenAccessEvaluator authZen;

  @Getter
  private boolean rbacEnabled = false;
  @Getter
  private boolean authZenEnabled = false;
  @Getter
  private Set<ProviderAuthorityExtractor> oauthExtractors = Collections.emptySet();

  public AccessControlService(RoleBasedAccessControlProperties properties,
                              Environment environment,
                              Optional<AuthZenAccessEvaluator> authZen) {
    this.properties = properties;
    this.environment = environment;
    this.authZen = authZen.orElse(null);
  }

  /**
   * Whether permissions are enforced at all, by YAML roles or by an AuthZEN PDP. {@link #isRbacEnabled()} stays about
   * YAML roles only: it selects the YAML role mappers of the OAuth2 and LDAP logins.
   */
  public boolean isAccessControlEnabled() {
    return rbacEnabled || authZenEnabled;
  }

  @PostConstruct
  public void init() {
    if (authZen != null) {
      initAuthZen();
      return;
    }
    if (CollectionUtils.isEmpty(properties.getRoles()) && properties.getDefaultRole() == null) {
      log.trace("No roles provided, disabling RBAC");
      return;
    }
    rbacEnabled = true;

    this.oauthExtractors = properties.getRoles()
        .stream()
        .map(role -> role.getSubjects()
            .stream()
            .map(Subject::getProvider)
            .distinct()
            .map(provider -> switch (provider) {
                  case OAUTH_COGNITO -> new CognitoAuthorityExtractor();
                  case OAUTH_GOOGLE -> new GoogleAuthorityExtractor();
                  case OAUTH_GITHUB -> new GithubAuthorityExtractor();
                  case OAUTH -> new OauthAuthorityExtractor();
                  default -> null;
                }
            ).filter(Objects::nonNull)
            .collect(Collectors.toSet()))
        .flatMap(Set::stream)
        .collect(Collectors.toSet());

    var authType = environment.getProperty("auth.type");
    if (DISABLED.getValue().equalsIgnoreCase(authType) || LOGIN_FORM.getValue().equalsIgnoreCase(authType)) {
      log.error("Roles are configured, but auth type [{}] doesn't support RBAC.", authType);
    }
  }

  private void initAuthZen() {
    var authType = environment.getProperty("auth.type");
    if (StringUtils.isBlank(authType) || DISABLED.getValue().equalsIgnoreCase(authType)) {
      throw new IllegalStateException("rbac.authzen requires authentication (auth.type must not be DISABLED)");
    }
    if (CollectionUtils.isNotEmpty(properties.getRoles()) || properties.getDefaultRole() != null) {
      log.warn("rbac.roles / rbac.default-role are ignored because rbac.authzen.enabled=true");
    }
    authZenEnabled = true;
  }

  public Mono<Void> validateAccess(AccessContext context) {
    return isAccessible(context)
        .flatMap(allowed -> allowed ? Mono.empty() : Mono.error(new AccessDeniedException(ACCESS_DENIED)))
        .then();
  }

  private Mono<Boolean> isAccessible(AccessContext context) {
    if (authZenEnabled) {
      return authZen.isAccessible(context);
    }
    if (!rbacEnabled) {
      return Mono.just(true);
    }
    return getUser().map(user -> isAccessible(user, context)).defaultIfEmpty(false);
  }

  private boolean isAccessible(AuthenticatedUser user, AccessContext context) {
    if (context.cluster() != null && !isClusterAccessible(context.cluster(), user)) {
      return false;
    }
    return context.isAccessible(getUserPermissions(user, context.cluster()));
  }

  private List<Permission> getUserPermissions(AuthenticatedUser user, @Nullable String clusterName) {
    List<Role> filteredRoles = properties.getRoles()
            .stream()
            .filter(filterRole(user))
            .filter(role -> clusterName == null || role.getClusters().stream().anyMatch(clusterName::equalsIgnoreCase))
            .toList();

    // if no roles are found, check if default role is set
    if (filteredRoles.isEmpty() && properties.getDefaultRole() != null) {
      return properties.getDefaultRole().getPermissions();
    }

    return filteredRoles.stream()
            .flatMap(role -> role.getPermissions().stream())
            .toList();
  }

  public static Mono<AuthenticatedUser> getUser() {
    return ReactiveSecurityContextHolder.getContext()
        .map(SecurityContext::getAuthentication)
        .filter(authentication -> authentication.getPrincipal() instanceof RbacUser)
        .map(authentication -> ((RbacUser) authentication.getPrincipal()))
        .map(user -> new AuthenticatedUser(user.name(), user.groups()));
  }

  private boolean isClusterAccessible(String clusterName, AuthenticatedUser user) {
    Assert.isTrue(StringUtils.isNotEmpty(clusterName), "cluster value is empty");
    boolean isAccessible = properties.getRoles()
        .stream()
        .filter(filterRole(user))
        .anyMatch(role -> role.getClusters().stream().anyMatch(clusterName::equalsIgnoreCase));
    
    return isAccessible || properties.getDefaultRole() != null;
  }

  public Mono<Boolean> isClusterAccessible(ClusterDTO cluster) {
    if (authZenEnabled) {
      return authZen.isAccessible(AccessContext.builder().cluster(cluster.getName()).build());
    }
    if (!rbacEnabled) {
      return Mono.just(true);
    }
    return getUser().map(u -> isClusterAccessible(cluster.getName(), u));
  }

  public Mono<List<InternalTopic>> filterViewableTopics(List<InternalTopic> topics, String clusterName) {
    return filterAccessible(topics, topic -> AccessContext.builder()
        .cluster(clusterName)
        .topicActions(topic.getName(), TopicAction.VIEW)
        .build());
  }

  /**
   * Bulk variant of the per-item checks: keeps the items whose context is accessible, preserving order.
   * In AuthZEN mode the whole list is evaluated in a single PDP round trip; in YAML mode the user is resolved once.
   */
  public <T> Mono<List<T>> filterAccessible(List<T> items, Function<T, AccessContext> toContext) {
    if (items.isEmpty()) {
      return Mono.just(Collections.emptyList());
    }
    if (authZenEnabled) {
      return authZen.filter(items, toContext);
    }
    if (!rbacEnabled) {
      return Mono.just(items);
    }
    return getUser()
        .map(user -> items.stream()
            .filter(item -> isAccessible(user, toContext.apply(item)))
            .toList())
        .defaultIfEmpty(Collections.emptyList());
  }

  public <T> Mono<List<T>> filterViewableConnects(List<T> connects,
                                                  Function<T, String> connectName,
                                                  String clusterName) {
    if (connects.isEmpty()) {
      return Mono.just(Collections.emptyList());
    }
    if (authZenEnabled) {
      return authZen.filter(connects, connect -> AccessContext.builder()
          .cluster(clusterName)
          .connectActions(connectName.apply(connect), ConnectAction.VIEW)
          .build());
    }
    if (!rbacEnabled) {
      return Mono.just(connects);
    }
    return getUser()
        .map(user -> connects.stream()
            .filter(connect -> isConnectAccessible(user, connectName.apply(connect), clusterName))
            .toList())
        .defaultIfEmpty(Collections.emptyList());
  }

  public Mono<Boolean> isConsumerGroupAccessible(String groupId, String clusterName) {
    return isAccessible(
        AccessContext.builder()
            .cluster(clusterName)
            .consumerGroupActions(groupId, ConsumerGroupAction.VIEW)
            .build()
    );
  }

  public Mono<Boolean> isSchemaAccessible(String schema, String clusterName) {
    return isAccessible(
        AccessContext.builder()
            .cluster(clusterName)
            .schemaActions(schema, SchemaAction.VIEW)
            .build()
    );
  }

  public Mono<Boolean> isConnectAccessible(ConnectDTO dto, String clusterName) {
    return isConnectAccessible(dto.getName(), clusterName);
  }

  public Mono<Boolean> isConnectAccessible(String connectName, String clusterName) {
    if (authZenEnabled) {
      return authZen.isAccessible(AccessContext.builder()
          .cluster(clusterName)
          .connectActions(connectName, ConnectAction.VIEW)
          .build());
    }
    if (!rbacEnabled) {
      return Mono.just(true);
    }
    return getUser().map(user -> isConnectAccessible(user, connectName, clusterName));
  }

  private boolean isConnectAccessible(AuthenticatedUser user, String connectName, String clusterName) {
    List<Permission> permissions = getUserPermissions(user, clusterName);
    // Check direct connect VIEW permission
    boolean hasConnectPermission = AccessContext.builder()
        .cluster(clusterName)
        .connectActions(connectName, ConnectAction.VIEW)
        .build()
        .isAccessible(permissions);
    if (hasConnectPermission) {
      return true;
    }
    // Also show connect if user has any connector VIEW permission for it
    return permissions.stream()
        .filter(p -> p.getResource() == Resource.CONNECTOR)
        .filter(p -> p.getParsedActions().contains(ConnectorAction.VIEW))
        .anyMatch(p -> connectorPermissionMatchesConnect(p.getValue(), connectName));
  }

  public Mono<Boolean> isConnectorAccessible(String connectName, String connectorName, String clusterName) {
    return isAccessible(
        AccessContext.builder()
            .cluster(clusterName)
            .connectorActions(connectName, connectorName, ConnectorAction.VIEW)
            .build()
    );
  }

  public List<Role> getRoles() {
    if (!rbacEnabled) {
      return Collections.emptyList();
    }
    return Collections.unmodifiableList(properties.getRoles());
  }

  public DefaultRole getDefaultRole() {
    if (authZenEnabled) {
      return null;
    }
    return properties.getDefaultRole();
  }

  private Predicate<Role> filterRole(AuthenticatedUser user) {
    return role -> user.groups().contains(role.getName());
  }

  /**
   * Checks if a connector permission value matches a given connect name.
   * Connector permission values are in format "connectPattern/connectorPattern".
   * This extracts the connect pattern and checks if connectName matches it.
   */
  private boolean connectorPermissionMatchesConnect(String permissionValue, String connectName) {
    if (permissionValue == null || !permissionValue.contains("/")) {
      return false;
    }
    String connectPattern = permissionValue.substring(0, permissionValue.indexOf('/'));
    return Pattern.compile(connectPattern).matcher(connectName).matches();
  }

}
