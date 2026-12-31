package io.github.org4j.keycloakticket;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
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
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.keycloak.util.JsonSerialization;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.images.builder.Transferable;

/** One Keycloak for every test class; Testcontainers removes it when the tests end. */
abstract class KeycloakTest {

  static WireMockServer backend;
  static GenericContainer<?> keycloak;
  static HttpClient http;
  static String tokenUrl;

  @BeforeAll
  static void start() throws IOException {
    http = HttpClient.newBuilder().cookieHandler(new BrowserCookies()).build();
    if (keycloak != null) {
      return;
    }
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
    tokenUrl =
        "http://localhost:"
            + keycloak.getMappedPort(8080)
            + "/realms/test/protocol/openid-connect/token";
  }

  @BeforeEach
  void reset() {
    backend.resetAll();
  }

  HttpResponse<String> refresh(DPoPKey key, String client, String refreshToken) throws Exception {
    return send(
        key.proof("POST", tokenUrl),
        Map.of("grant_type", "refresh_token", "client_id", client, "refresh_token", refreshToken));
  }

  HttpResponse<String> send(String proof, Map<String, String> form) throws Exception {
    return post(tokenUrl, proof, form);
  }

  HttpResponse<String> post(String url, String proof, Map<String, String> form) throws Exception {
    String body =
        form.entrySet().stream()
            .map(
                field ->
                    field.getKey()
                        + "="
                        + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
            .collect(Collectors.joining("&"));
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create(url))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body));
    if (proof != null) {
      request.header("DPoP", proof);
    }
    return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  static void answer(String path, int status, String body) {
    backend.stubFor(
        WireMock.post(urlEqualTo(path))
            .willReturn(
                status == 200 ? okJson(body) : aResponse().withStatus(status).withBody(body)));
  }

  static String answerBody(String subject, String sessionId, int level) {
    return "{\"subject\":\""
        + subject
        + "\",\"sessionId\":\""
        + sessionId
        + "\",\"claims\":{\"level\":"
        + level
        + ",\"acr\":\""
        + level
        + "\",\"deviceId\":\"device-1\",\"masterSince\":null}}";
  }

  static JsonNode json(String body) throws IOException {
    return JsonSerialization.mapper.readTree(body);
  }

  static JsonNode claims(String jwt) throws IOException {
    // A claim given twice makes strict readers refuse the token.
    return JsonSerialization.mapper
        .reader()
        .with(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
        .readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
  }
}
