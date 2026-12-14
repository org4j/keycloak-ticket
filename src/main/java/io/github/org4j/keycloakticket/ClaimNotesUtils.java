package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.CLAIM_NOTE_PREFIX;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.keycloak.models.UserSessionModel;
import org.keycloak.util.JsonSerialization;

// A session note holds text, so each claim is kept as its JSON: a number stays a number in the
// token.
final class ClaimNotesUtils {

  private ClaimNotesUtils() {}

  static void write(UserSessionModel userSession, Map<String, JsonNode> claims) {
    List<String> old =
        userSession.getNotes().keySet().stream()
            .filter(name -> name.startsWith(CLAIM_NOTE_PREFIX))
            .toList();
    old.forEach(userSession::removeNote);
    claims.forEach(
        (name, value) -> {
          if (value != null && !value.isNull()) {
            userSession.setNote(CLAIM_NOTE_PREFIX + name, value.toString());
          }
        });
  }

  static Map<String, JsonNode> read(UserSessionModel userSession) {
    Map<String, JsonNode> claims = new HashMap<>();
    userSession
        .getNotes()
        .forEach(
            (name, value) -> {
              if (name.startsWith(CLAIM_NOTE_PREFIX)) {
                claims.put(name.substring(CLAIM_NOTE_PREFIX.length()), parse(value));
              }
            });
    return claims;
  }

  private static JsonNode parse(String json) {
    try {
      return JsonSerialization.mapper.readTree(json);
    } catch (JsonProcessingException e) {
      throw new IllegalStateException("A claim note is not JSON", e);
    }
  }
}
