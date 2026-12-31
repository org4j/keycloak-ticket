package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.AUTH_METHOD;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.managers.UserSessionManager;

final class TicketSessions {

  private final KeycloakSession session;
  private final RealmModel realm;

  TicketSessions(KeycloakSession session, RealmModel realm) {
    this.session = session;
    this.realm = realm;
  }

  UserModel findOrAddUser(String subject) {
    UserModel user = session.users().getUserById(realm, subject);
    if (user != null) {
      return user;
    }
    UserModel added = session.users().addUser(realm, subject, subject, true, false);
    added.setEnabled(true);
    return added;
  }

  // The backend's session id becomes Keycloak's, so both name the same session.
  UserSessionModel open(UserModel user, TokenSession tokenSession) {
    UserSessionModel userSession =
        new UserSessionManager(session)
            .createUserSession(
                tokenSession.sessionId(),
                realm,
                user,
                user.getUsername(),
                session.getContext().getConnection().getRemoteHost(),
                AUTH_METHOD,
                false,
                null,
                null,
                UserSessionModel.SessionPersistenceState.PERSISTENT);
    ClaimNotesUtils.write(userSession, tokenSession.claims());
    return userSession;
  }
}
