package io.github.org4j.keycloakticket;

import static com.github.tomakehurst.wiremock.client.WireMock.equalToJson;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class BrowserSignInIT extends KeycloakTest {

  private static final String VERIFIER = "a-verifier-of-at-least-forty-three-characters-long";
  private static final String CALLBACK = "https://app.test/callback";

  private final DPoPKey page = new DPoPKey();
  private final DPoPKey app = new DPoPKey();
  private final String subject = UUID.randomUUID().toString();
  private final String sessionId = UUID.randomUUID().toString();

  BrowserSignInIT() throws Exception {}

  @Test
  void theUserSignsInOnTheBackendsPageAndTheAppGetsTokensBoundToItsOwnKey() throws Exception {
    answer("/redeem", 200, answerBody(subject, sessionId, 1));
    Map<String, String> asked = parameters(authorize());

    URI back = submit(asked.get("action"), page, "good");

    assertThat(asked).containsEntry("app", "web").doesNotContainKey("error");
    assertThat(back.toString()).startsWith(CALLBACK);
    assertThat(parameters(back)).containsEntry("state", "s1");
    JsonNode access = claims(tokens(back).get("access_token").asText());
    assertThat(access.get("sub").asText()).isEqualTo(subject);
    assertThat(access.get("sid").asText()).isEqualTo(sessionId);
    assertThat(access.get("level").asInt()).isEqualTo(1);
    assertThat(access.get("cnf").get("jkt").asText()).isEqualTo(app.thumbprint());
    backend.verify(
        postRequestedFor(urlEqualTo("/redeem"))
            .withRequestBody(
                equalToJson(
                    "{\"ticket\":\"good\",\"app\":\"web\",\"keyThumbprint\":\""
                        + page.thumbprint()
                        + "\"}")));
  }

  @Test
  void theBackendKnowsTheSessionByThePagesKeyWhenTheAppRefreshes() throws Exception {
    JsonNode tokens = signIn();
    answer("/verify", 200, answerBody(subject, sessionId, 2));

    HttpResponse<String> response = refresh(app, "web", tokens.get("refresh_token").asText());

    assertThat(response.statusCode()).isEqualTo(200);
    JsonNode access = claims(json(response.body()).get("access_token").asText());
    assertThat(access.get("level").asInt()).isEqualTo(2);
    assertThat(access.get("acr").asText()).isEqualTo("2");
    assertThat(access.get("cnf").get("jkt").asText()).isEqualTo(app.thumbprint());
    backend.verify(
        postRequestedFor(urlEqualTo("/verify")).withRequestBody(equalToJson(sessionOfThePage())));
  }

  @Test
  void reusedRefreshTokenRevokesThePagesSession() throws Exception {
    JsonNode tokens = signIn();
    answer("/verify", 200, answerBody(subject, sessionId, 1));
    answer("/revoke", 204, "");
    String spent = tokens.get("refresh_token").asText();
    refresh(app, "web", spent);

    HttpResponse<String> reused = refresh(app, "web", spent);

    assertThat(reused.statusCode()).isEqualTo(400);
    backend.verify(
        postRequestedFor(urlEqualTo("/revoke")).withRequestBody(equalToJson(sessionOfThePage())));
  }

  @Test
  void signingOutOfTheAppTellsTheBackendWhichSessionEnded() throws Exception {
    JsonNode tokens = signIn();
    answer("/logout", 204, "");
    String logoutUrl = tokenUrl.replace("/token", "/logout");

    HttpResponse<String> response =
        post(
            logoutUrl,
            null,
            Map.of(
                "id_token_hint",
                tokens.get("id_token").asText(),
                "post_logout_redirect_uri",
                "https://app.test/"));

    assertThat(location(response).toString()).isEqualTo("https://app.test/");
    String form =
        backend.findAll(postRequestedFor(urlEqualTo("/logout"))).getFirst().getBodyAsString();
    JsonNode logout = claims(form.substring("logout_token=".length()));
    assertThat(logout.get("sub").asText()).isEqualTo(subject);
    assertThat(logout.get("sid").asText()).isEqualTo(sessionId);
    assertThat(refresh(app, "web", tokens.get("refresh_token").asText()).statusCode())
        .isEqualTo(400);
  }

  @Test
  void refusedTicketGoesBackToThePage() throws Exception {
    answer("/redeem", 403, "{}");

    URI back = submit(parameters(authorize()).get("action"), page, "spent");

    assertThat(back.toString()).startsWith("https://bank.test/sign-in#");
    assertThat(parameters(back)).containsEntry("error", "refused").containsKey("action");
  }

  @Test
  void backendDownGoesBackToThePageAndTheUserMayTryAgain() throws Exception {
    answer("/redeem", 500, "{}");
    URI down = submit(parameters(authorize()).get("action"), page, "good");
    answer("/redeem", 200, answerBody(subject, sessionId, 1));

    URI back = submit(parameters(down).get("action"), page, "good");

    assertThat(parameters(down)).containsEntry("error", "unavailable");
    assertThat(back.toString()).startsWith(CALLBACK);
  }

  @Test
  void ticketWithoutAProofOfThePagesKeyIsRefusedBeforeTheBackendIsAsked() throws Exception {
    String action = parameters(authorize()).get("action");

    HttpResponse<String> response = post(action, null, Map.of("ticket", "good"));

    assertThat(parameters(location(response))).containsEntry("error", "refused");
    backend.verify(0, postRequestedFor(urlEqualTo("/redeem")));
  }

  @Test
  void anotherBrowserCannotFinishTheSignIn() throws Exception {
    String action = parameters(authorize()).get("action");
    http = HttpClient.newBuilder().cookieHandler(new BrowserCookies()).build();

    HttpResponse<String> response =
        post(action, null, Map.of("ticket", "good", "dpop", page.proof("POST", endpoint(action))));

    assertThat(response.headers().firstValue("Location").orElse("")).doesNotStartWith(CALLBACK);
    backend.verify(0, postRequestedFor(urlEqualTo("/redeem")));
  }

  @Test
  void decliningSendsTheUserBackToTheApp() throws Exception {
    HttpResponse<String> response =
        post(parameters(authorize()).get("action"), null, Map.of("cancel", "true"));

    assertThat(location(response).toString()).startsWith(CALLBACK);
    assertThat(parameters(location(response))).containsEntry("error", "access_denied");
  }

  private JsonNode signIn() throws Exception {
    answer("/redeem", 200, answerBody(subject, sessionId, 1));
    return tokens(submit(parameters(authorize()).get("action"), page, "good"));
  }

  private URI authorize() throws Exception {
    String challenge =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                MessageDigest.getInstance("SHA-256")
                    .digest(VERIFIER.getBytes(StandardCharsets.UTF_8)));
    HttpResponse<String> response =
        http.send(
            HttpRequest.newBuilder(
                    URI.create(
                        tokenUrl.replace("/token", "/auth")
                            + "?response_type=code&client_id=web&scope=openid&state=s1"
                            + "&code_challenge_method=S256&code_challenge="
                            + challenge
                            + "&redirect_uri="
                            + CALLBACK))
                .build(),
            HttpResponse.BodyHandlers.ofString());
    URI page = location(response);
    assertThat(page.toString()).startsWith("https://bank.test/sign-in#");
    return page;
  }

  private URI submit(String action, DPoPKey key, String ticket) throws Exception {
    return location(
        post(action, null, Map.of("ticket", ticket, "dpop", key.proof("POST", endpoint(action)))));
  }

  private JsonNode tokens(URI back) throws Exception {
    HttpResponse<String> response =
        send(
            app.proof("POST", tokenUrl),
            Map.of(
                "grant_type",
                "authorization_code",
                "client_id",
                "web",
                "code",
                parameters(back).get("code"),
                "code_verifier",
                VERIFIER,
                "redirect_uri",
                CALLBACK));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    return json(response.body());
  }

  private String sessionOfThePage() throws Exception {
    return "{\"subject\":\""
        + subject
        + "\",\"sessionId\":\""
        + sessionId
        + "\",\"keyThumbprint\":\""
        + page.thumbprint()
        + "\"}";
  }

  private static String endpoint(String url) {
    return url.substring(0, url.indexOf('?'));
  }

  private static URI location(HttpResponse<String> response) {
    return URI.create(
        response
            .headers()
            .firstValue("Location")
            .orElseThrow(() -> new AssertionError(response.statusCode() + " without a Location")));
  }

  private static Map<String, String> parameters(URI uri) {
    String raw = uri.getRawFragment() == null ? uri.getRawQuery() : uri.getRawFragment();
    return Arrays.stream(raw.split("&"))
        .map(pair -> pair.split("=", 2))
        .collect(
            Collectors.toMap(
                pair -> pair[0], pair -> URLDecoder.decode(pair[1], StandardCharsets.UTF_8)));
  }
}
