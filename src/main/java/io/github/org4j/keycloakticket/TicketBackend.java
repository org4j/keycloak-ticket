package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.REVOKE_URL_ATTRIBUTE;

import java.io.IOException;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpResponse;
import org.keycloak.models.KeycloakSession;

// Keycloak's own HTTP client: its truststore and client keystore give the call mutual TLS.
@Slf4j
final class TicketBackend {

  private final KeycloakSession session;

  TicketBackend(KeycloakSession session) {
    this.session = session;
  }

  TokenSession redeem(String url, String ticket, String keyThumbprint, @Nullable String app) {
    return post(url, new TicketRequest(ticket, keyThumbprint, app));
  }

  TokenSession verify(String url, String subject, String sessionId, String keyThumbprint) {
    return post(url, new RefreshRequest(subject, sessionId, keyThumbprint));
  }

  // A failure is only logged: the app is refused either way.
  void revoke(@Nullable String url, String subject, String sessionId, String keyThumbprint) {
    if (url == null) {
      log.error(
          "The client has no {}, so session {} stays open at the backend",
          REVOKE_URL_ATTRIBUTE,
          sessionId);
      return;
    }
    try (SimpleHttpResponse response =
        SimpleHttp.create(session)
            .doPost(url)
            .json(new RefreshRequest(subject, sessionId, keyThumbprint))
            .asResponse()) {
      int status = response.getStatus();
      if (status / 100 != 2) {
        log.error(
            "Ticket backend {} answered {} to ending session {}: {}",
            url,
            status,
            sessionId,
            response.asString());
      }
    } catch (IOException e) {
      log.error("Ticket backend {} could not be reached to end session {}", url, sessionId, e);
    }
  }

  private TokenSession post(String url, Object body) {
    try (SimpleHttpResponse response =
        SimpleHttp.create(session).doPost(url).json(body).acceptJson().asResponse()) {
      int status = response.getStatus();
      if (status == 200) {
        return response.asJson(TokenSession.class);
      }
      if (status >= 400 && status < 500) {
        throw new TicketRefusedException(status);
      }
      BackendUnavailableException failure =
          new BackendUnavailableException("The backend answered " + status);
      log.error("Ticket backend {} answered {}: {}", url, status, response.asString(), failure);
      throw failure;
    } catch (IOException e) {
      log.error("Ticket backend {} could not be reached", url, e);
      throw new BackendUnavailableException("The backend could not be reached", e);
    }
  }
}
