package io.github.org4j.keycloakticket;

import java.io.IOException;
import lombok.extern.slf4j.Slf4j;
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

  TicketAnswer take(String url, String ticket, String keyThumbprint) {
    return post(url, new TakeRequest(ticket, keyThumbprint));
  }

  TicketAnswer check(String url, String subject, String sessionId, String keyThumbprint) {
    return post(url, new CheckRequest(subject, sessionId, keyThumbprint));
  }

  private TicketAnswer post(String url, Object body) {
    try (SimpleHttpResponse response =
        SimpleHttp.create(session).doPost(url).json(body).acceptJson().asResponse()) {
      int status = response.getStatus();
      if (status == 200) {
        return response.asJson(TicketAnswer.class);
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
