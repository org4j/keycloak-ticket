package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.REDEEM_URL_ATTRIBUTE;
import static io.github.org4j.keycloakticket.TicketConstants.SIGN_IN_URL_ATTRIBUTE;
import static io.github.org4j.keycloakticket.TicketConstants.TICKET_PARAM;

import jakarta.ws.rs.core.Response;
import java.util.Set;
import org.keycloak.OAuthErrorException;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.TokenManager;
import org.keycloak.protocol.oidc.grants.OAuth2GrantTypeBase;
import org.keycloak.representations.dpop.DPoP;
import org.keycloak.services.CorsErrorResponseException;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.AuthenticationSessionManager;
import org.keycloak.services.util.DPoPUtil;
import org.keycloak.sessions.AuthenticationSessionModel;

final class TicketGrantType extends OAuth2GrantTypeBase {

  @Override
  public Response process(Context context) {
    setContext(context);

    String url = client.getAttribute(REDEEM_URL_ATTRIBUTE);
    // An app that signs in on the page needs its user's consent, which only that way asks for.
    if (url == null || client.getAttribute(SIGN_IN_URL_ATTRIBUTE) != null) {
      throw refuse(
          OAuthErrorException.UNAUTHORIZED_CLIENT,
          "Client may not use tickets",
          Response.Status.BAD_REQUEST);
    }
    String ticket = formParams.getFirst(TICKET_PARAM);
    if (ticket == null || ticket.isBlank()) {
      throw refuse(
          OAuthErrorException.INVALID_REQUEST, "Missing ticket", Response.Status.BAD_REQUEST);
    }
    DPoP proof = session.getAttribute(DPoPUtil.DPOP_SESSION_ATTRIBUTE, DPoP.class);
    if (proof == null) {
      throw refuse(
          OAuthErrorException.INVALID_REQUEST,
          "DPoP proof is required",
          Response.Status.BAD_REQUEST);
    }

    TokenSession tokenSession;
    try {
      tokenSession = new TicketBackend(session).redeem(url, ticket, proof.getThumbprint(), null);
    } catch (TicketRefusedException e) {
      throw refuse(
          OAuthErrorException.INVALID_GRANT, "Ticket refused", Response.Status.BAD_REQUEST);
    } catch (BackendUnavailableException e) {
      throw refuse(
          OAuthErrorException.TEMPORARILY_UNAVAILABLE,
          "Try again later",
          Response.Status.SERVICE_UNAVAILABLE);
    }

    TicketSessions sessions = new TicketSessions(session, realm);
    UserModel user = sessions.findOrAddUser(tokenSession.subject());
    event.user(user).detail(Details.USERNAME, user.getUsername());
    if (!user.isEnabled()) {
      throw refuse(OAuthErrorException.INVALID_GRANT, "User disabled", Response.Status.BAD_REQUEST);
    }

    String scope = getRequestedScopes();
    AuthenticationSessionModel authSession =
        new AuthenticationSessionManager(session)
            .createAuthenticationSession(realm, false)
            .createAuthenticationSession(client);
    authSession.setAuthenticatedUser(user);
    authSession.setProtocol(OIDCLoginProtocol.LOGIN_PROTOCOL);
    authSession.setClientNote(
        OIDCLoginProtocol.ISSUER,
        Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName()));
    authSession.setClientNote(OIDCLoginProtocol.SCOPE_PARAM, scope);

    UserSessionModel userSession = sessions.open(user, tokenSession);
    event.session(userSession);

    AuthenticationManager.setClientScopesInSession(session, authSession);
    ClientSessionContext clientSessionCtx =
        TokenManager.attachAuthenticationSession(session, userSession, authSession);
    updateUserSessionFromClientAuth(userSession);
    return createTokenResponse(user, userSession, clientSessionCtx, scope, true, null);
  }

  private CorsErrorResponseException refuse(String error, String reason, Response.Status status) {
    event.detail(Details.REASON, reason);
    event.error(Errors.INVALID_REQUEST);
    return new CorsErrorResponseException(cors, error, reason, status);
  }

  @Override
  public EventType getEventType() {
    return EventType.LOGIN;
  }

  @Override
  public Set<String> getTokenParameterNames() {
    return Set.of(TICKET_PARAM);
  }
}
