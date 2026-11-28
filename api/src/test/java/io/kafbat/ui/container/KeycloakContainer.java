package io.kafbat.ui.container;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.stream.Collectors;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

/**
 * Keycloak with the experimental OpenID AuthZEN feature and the test realm {@code kafbat}
 * ({@code src/test/resources/keycloak/kafbat-realm.json}): users alice (kafka-admins), bob (kafka-viewers, only
 * {@code public-*} topics) and carol (no group).
 *
 * <p>Every URL is built from the same host and mapped port and no hostname is configured, so user tokens fetched by
 * the test and the client-credentials token of the application carry the same issuer.
 */
public class KeycloakContainer extends GenericContainer<KeycloakContainer> {

  public static final String REALM = "kafbat";
  public static final String PEP_CLIENT_ID = "kafbat-pep";
  public static final String PEP_CLIENT_SECRET = "pep-secret";

  private static final String LOGIN_CLIENT_ID = "kafbat-test-login";
  private static final int HTTP_PORT = 8080;
  private static final ObjectMapper MAPPER = new ObjectMapper();

  public KeycloakContainer() {
    super("quay.io/keycloak/keycloak:26.8.2");
    withExposedPorts(HTTP_PORT);
    withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin");
    withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin");
    // Keycloak requires the import file to be named after the realm
    withCopyFileToContainer(MountableFile.forClasspathResource("keycloak/kafbat-realm.json"),
        "/opt/keycloak/data/import/kafbat-realm.json");
    withCommand("start-dev", "--features=authzen", "--import-realm");
    // health endpoints live on the management port (9000) since Keycloak 25; the realm metadata is enough here
    waitingFor(Wait.forHttp("/realms/" + REALM + "/.well-known/openid-configuration")
        .forPort(HTTP_PORT)
        .forStatusCode(200)
        .withStartupTimeout(Duration.ofMinutes(3)));
  }

  public String realmUrl() {
    return "http://" + getHost() + ":" + getMappedPort(HTTP_PORT) + "/realms/" + REALM;
  }

  public String issuerUri() {
    return realmUrl();
  }

  public String jwksUri() {
    return realmUrl() + "/protocol/openid-connect/certs";
  }

  public String tokenUrl() {
    return realmUrl() + "/protocol/openid-connect/token";
  }

  /**
   * PDP base URL; the AuthZEN endpoints are {@code <authzenUrl>/access/v1/evaluation(s)}.
   */
  public String authzenUrl() {
    return realmUrl() + "/authzen";
  }

  /**
   * Access token of a realm user (password grant through the public test client).
   */
  public String userToken(String username, String password) {
    String form = Map.of(
            "grant_type", "password",
            "client_id", LOGIN_CLIENT_ID,
            "username", username,
            "password", password)
        .entrySet().stream()
        .map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
        .collect(Collectors.joining("&"));
    HttpRequest request = HttpRequest.newBuilder(URI.create(tokenUrl()))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(form))
        .build();
    try (HttpClient http = HttpClient.newHttpClient()) {
      HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() != 200) {
        throw new IllegalStateException("Token request for " + username + " failed: " + response.statusCode());
      }
      return MAPPER.readTree(response.body()).get("access_token").asText();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }
}
