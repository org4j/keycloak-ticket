package io.github.org4j.keycloakticket;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalToJson;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.github.tomakehurst.wiremock.WireMockServer;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

class TicketGrantIT {

  private static final String GRANT = TicketConstants.GRANT_TYPE;

  private static WireMockServer backend;
  private static GenericContainer<?> keycloak;
  private static HttpClient http;
  private static String tokenUrl;

  @BeforeAll
  static void start() throws IOException {
    backend = new WireMockServer(options().dynamicPort());
    backend.start();
    Testcontainers.exposeHostPorts(backend.port());
    String realm =
        Files.readString(Path.of("src/integrationTest/resources/test-realm.json"))
            .replace("BACKEND", "http://host.testcontainers.internal:" + backend.port());
    keycloak =
        new GenericContainer<>(
                new ImageFromDockerfile("org4j/keycloak-ticket-test", true)
                    .withFileFromPath(".", Path.of(System.getProperty("image.context")))
                    .withBuildArg("KEYCLOAK_VERSION", System.getProperty("keycloak.version")))
            .withExposedPorts(8080)
            .withCopyToContainer(
                Transferable.of(realm), "/opt/keycloak/data/import/test-realm.json")
            .withCommand("start-dev", "--import-realm")
            .waitingFor(
                Wait.forHttp("/realms/test")
                    .forPort(8080)
                    .withStartupTimeout(Duration.ofMinutes(3)));
    keycloak.start();
    http = HttpClient.newHttpClient();
    tokenUrl =
        "http://localhost:"
            + keycloak.getMappedPort(8080)
            + "/realms/test/protocol/openid-connect/token";
  }

  @AfterAll
  static void stop() {
    keycloak.stop();
    backend.stop();
  }

  @BeforeEach
  void reset() {
    backend.resetAll();
  }

  @Test
  void ticketGivesTokensBoundToTheAppsKey() throws Exception {
    DPoPKey key = new DPoPKey();
    String subject = UUID.randomUUID().toString();
    String sessionId = UUID.randomUUID().toString();
    answer("/redeem", 200, answerBody(subject, sessionId, 1));

    HttpResponse<String> response = redeemTicket(key, "good");

    assertThat(response.statusCode()).isEqualTo(200);
    JsonNode body = json(response.body());
    assertThat(body.get("token_type").asText()).isEqualTo("DPoP");
    assertThat(body.get("refresh_token").asText()).isNotBlank();
    JsonNode access = claims(body.get("access_token").asText());
    assertThat(access.get("sub").asText()).isEqualTo(subject);
    assertThat(access.get("sid").asText()).isEqualTo(sessionId);
    assertThat(access.get("cnf").get("jkt").asText()).isEqualTo(key.thumbprint());
    assertThat(access.get("level").isInt()).isTrue();
    assertThat(access.get("level").asInt()).isEqualTo(1);
    assertThat(access.has("masterSince")).isFalse();
    assertThat(access.get("deviceId").asText()).isEqualTo("device-1");
    backend.verify(
        postRequestedFor(urlEqualTo("/redeem"))
            .withRequestBody(
                equalToJson(
                    "{\"ticket\":\"good\",\"keyThumbprint\":\"" + key.thumbprint() + "\"}")));
  }

  @Test
  void refusedTicketGetsNoTokens() throws Exception {
    answer("/redeem", 401, "{}");

    HttpResponse<String> response = redeemTicket(new DPoPKey(), "spent");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response.body()).get("error").asText()).isEqualTo("invalid_grant");
  }

  @Test
  void ticketWithoutProofIsRefusedBeforeTheBackendIsAsked() throws Exception {
    HttpResponse<String> response =
        send(null, Map.of("grant_type", GRANT, "client_id", "app", "ticket", "good"));

    assertThat(response.statusCode()).isEqualTo(400);
    backend.verify(0, postRequestedFor(urlEqualTo("/redeem")));
  }

  @Test
  void clientWithoutTicketsIsRefused() throws Exception {
    DPoPKey key = new DPoPKey();
    HttpResponse<String> response =
        send(
            key.proof("POST", tokenUrl),
            Map.of("grant_type", GRANT, "client_id", "other", "ticket", "good"));

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response.body()).get("error").asText()).isEqualTo("unauthorized_client");
  }

  @Test
  void backendDownMeansTryAgainLater() throws Exception {
    answer("/redeem", 500, "{}");

    HttpResponse<String> response = redeemTicket(new DPoPKey(), "good");

    assertThat(response.statusCode()).isEqualTo(503);
    assertThat(json(response.body()).get("error").asText()).isEqualTo("temporarily_unavailable");
  }

  @Test
  void refreshVerifiesWithTheBackendFirstAndTakesItsNewClaims() throws Exception {
    DPoPKey key = new DPoPKey();
    String subject = UUID.randomUUID().toString();
    String sessionId = UUID.randomUUID().toString();
    String refreshToken = signIn(key, subject, sessionId);
    answer("/verify", 200, answerBody(subject, sessionId, 2));

    HttpResponse<String> response = refresh(key, refreshToken);

    assertThat(response.statusCode()).isEqualTo(200);
    JsonNode access = claims(json(response.body()).get("access_token").asText());
    assertThat(access.get("level").asInt()).isEqualTo(2);
    assertThat(access.get("cnf").get("jkt").asText()).isEqualTo(key.thumbprint());
    backend.verify(
        postRequestedFor(urlEqualTo("/verify"))
            .withRequestBody(
                equalToJson(
                    "{\"subject\":\""
                        + subject
                        + "\",\"sessionId\":\""
                        + sessionId
                        + "\",\"keyThumbprint\":\""
                        + key.thumbprint()
                        + "\"}")));
  }

  @Test
  void refusedRefreshGetsNoTokens() throws Exception {
    DPoPKey key = new DPoPKey();
    String refreshToken = signIn(key, UUID.randomUUID().toString(), UUID.randomUUID().toString());
    answer("/verify", 403, "{}");

    HttpResponse<String> response = refresh(key, refreshToken);

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response.body()).get("error").asText()).isEqualTo("invalid_grant");
  }

  @Test
  void backendDownLeavesTheRefreshTokenUnspent() throws Exception {
    DPoPKey key = new DPoPKey();
    String subject = UUID.randomUUID().toString();
    String sessionId = UUID.randomUUID().toString();
    String refreshToken = signIn(key, subject, sessionId);
    answer("/verify", 500, "{}");

    HttpResponse<String> down = refresh(key, refreshToken);
    answer("/verify", 200, answerBody(subject, sessionId, 1));
    HttpResponse<String> back = refresh(key, refreshToken);

    assertThat(down.statusCode()).isEqualTo(503);
    assertThat(back.statusCode()).isEqualTo(200);
  }

  @Test
  void reusedRefreshTokenRevokesTheSessionHereAndAtTheBackend() throws Exception {
    DPoPKey key = new DPoPKey();
    String subject = UUID.randomUUID().toString();
    String sessionId = UUID.randomUUID().toString();
    String spent = signIn(key, subject, sessionId);
    answer("/verify", 200, answerBody(subject, sessionId, 1));
    answer("/revoke", 204, "");
    HttpResponse<String> refreshed = refresh(key, spent);
    String latest = json(refreshed.body()).get("refresh_token").asText();

    HttpResponse<String> reused = refresh(key, spent);
    HttpResponse<String> afterwards = refresh(key, latest);

    assertThat(refreshed.statusCode()).isEqualTo(200);
    assertThat(reused.statusCode()).isEqualTo(400);
    assertThat(json(reused.body()).get("error").asText()).isEqualTo("invalid_grant");
    assertThat(afterwards.statusCode()).isEqualTo(400);
    backend.verify(1, postRequestedFor(urlEqualTo("/verify")));
    backend.verify(
        1,
        postRequestedFor(urlEqualTo("/revoke"))
            .withRequestBody(
                equalToJson(
                    "{\"subject\":\""
                        + subject
                        + "\",\"sessionId\":\""
                        + sessionId
                        + "\",\"keyThumbprint\":\""
                        + key.thumbprint()
                        + "\"}")));
  }

  @Test
  void refreshWithAnotherKeyIsRefusedBeforeTheBackendIsAsked() throws Exception {
    DPoPKey key = new DPoPKey();
    String refreshToken = signIn(key, UUID.randomUUID().toString(), UUID.randomUUID().toString());

    HttpResponse<String> response = refresh(new DPoPKey(), refreshToken);

    assertThat(response.statusCode()).isEqualTo(400);
    backend.verify(0, postRequestedFor(urlEqualTo("/verify")));
  }

  private String signIn(DPoPKey key, String subject, String sessionId) throws Exception {
    answer("/redeem", 200, answerBody(subject, sessionId, 1));
    HttpResponse<String> response = redeemTicket(key, "good");
    assertThat(response.statusCode()).isEqualTo(200);
    return json(response.body()).get("refresh_token").asText();
  }

  private HttpResponse<String> redeemTicket(DPoPKey key, String ticket) throws Exception {
    return send(
        key.proof("POST", tokenUrl),
        Map.of("grant_type", GRANT, "client_id", "app", "ticket", ticket));
  }

  private HttpResponse<String> refresh(DPoPKey key, String refreshToken) throws Exception {
    return send(
        key.proof("POST", tokenUrl),
        Map.of("grant_type", "refresh_token", "client_id", "app", "refresh_token", refreshToken));
  }

  private HttpResponse<String> send(String proof, Map<String, String> form) throws Exception {
    String body =
        form.entrySet().stream()
            .map(
                field ->
                    field.getKey()
                        + "="
                        + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
            .collect(Collectors.joining("&"));
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create(tokenUrl))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body));
    if (proof != null) {
      request.header("DPoP", proof);
    }
    return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private static void answer(String path, int status, String body) {
    backend.stubFor(
        post(urlEqualTo(path))
            .willReturn(
                status == 200 ? okJson(body) : aResponse().withStatus(status).withBody(body)));
  }

  private static String answerBody(String subject, String sessionId, int level) {
    return "{\"subject\":\""
        + subject
        + "\",\"sessionId\":\""
        + sessionId
        + "\",\"claims\":{\"level\":"
        + level
        + ",\"deviceId\":\"device-1\",\"masterSince\":null}}";
  }

  private static JsonNode json(String body) throws IOException {
    return JsonSerialization.mapper.readTree(body);
  }

  private static JsonNode claims(String jwt) throws IOException {
    return json(
        new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8));
  }
}
