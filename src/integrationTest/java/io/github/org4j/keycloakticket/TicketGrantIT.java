package io.github.org4j.keycloakticket;

import static com.github.tomakehurst.wiremock.client.WireMock.equalToJson;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class TicketGrantIT extends KeycloakTest {

  private static final String GRANT = TicketConstants.GRANT_TYPE;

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
  void clientThatSignsUsersInOnThePageMayNotTradeATicketItself() throws Exception {
    DPoPKey key = new DPoPKey();
    answer(
        "/redeem", 200, answerBody(UUID.randomUUID().toString(), UUID.randomUUID().toString(), 1));

    HttpResponse<String> response =
        send(
            key.proof("POST", tokenUrl),
            Map.of("grant_type", GRANT, "client_id", "web", "ticket", "good"));

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(json(response.body()).get("error").asText()).isEqualTo("unauthorized_client");
    backend.verify(0, postRequestedFor(urlEqualTo("/redeem")));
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

    HttpResponse<String> response = refresh(key, "app", refreshToken);

    assertThat(response.statusCode()).isEqualTo(200);
    JsonNode access = claims(json(response.body()).get("access_token").asText());
    assertThat(access.get("level").asInt()).isEqualTo(2);
    assertThat(access.get("acr").asText()).isEqualTo("2");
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

    HttpResponse<String> response = refresh(key, "app", refreshToken);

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

    HttpResponse<String> down = refresh(key, "app", refreshToken);
    answer("/verify", 200, answerBody(subject, sessionId, 1));
    HttpResponse<String> back = refresh(key, "app", refreshToken);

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
    HttpResponse<String> refreshed = refresh(key, "app", spent);
    String latest = json(refreshed.body()).get("refresh_token").asText();

    HttpResponse<String> reused = refresh(key, "app", spent);
    HttpResponse<String> afterwards = refresh(key, "app", latest);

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

    HttpResponse<String> response = refresh(new DPoPKey(), "app", refreshToken);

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
}
