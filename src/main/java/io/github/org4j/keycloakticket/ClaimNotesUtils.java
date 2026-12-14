package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.CLAIM_NOTE_PREFIX;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.keycloak.models.UserSessionModel;

final class ClaimNotesUtils {

  private ClaimNotesUtils() {}

  static void write(UserSessionModel userSession, Map<String, String> claims) {
    List<String> old =
        userSession.getNotes().keySet().stream()
            .filter(name -> name.startsWith(CLAIM_NOTE_PREFIX))
            .toList();
    old.forEach(userSession::removeNote);
    claims.forEach((name, value) -> userSession.setNote(CLAIM_NOTE_PREFIX + name, value));
  }

  static Map<String, String> read(UserSessionModel userSession) {
    return userSession.getNotes().entrySet().stream()
        .filter(note -> note.getKey().startsWith(CLAIM_NOTE_PREFIX))
        .collect(
            Collectors.toMap(
                note -> note.getKey().substring(CLAIM_NOTE_PREFIX.length()), Map.Entry::getValue));
  }
}
