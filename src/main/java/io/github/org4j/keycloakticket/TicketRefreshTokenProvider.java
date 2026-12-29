package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.KEY_NOTE;
import static io.github.org4j.keycloakticket.TicketConstants.REVOKE_URL_ATTRIBUTE;
import static io.github.org4j.keycloakticket.TicketConstants.VERIFY_URL_ATTRIBUTE;

import jakarta.ws.rs.core.Response;
import org.keycloak.OAuthErrorException;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.TokenManager;
import org.keycloak.protocol.oidc.refresh.DefaultRefreshTokenProvider;
import org.keycloak.protocol.oidc.refresh.InitialRefreshTokenContext;
import org.keycloak.protocol.oidc.refresh.RefreshTokenContext;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.RefreshToken;
import org.keycloak.services.CorsErrorResponseException;

// Keycloak has checked the token and its DPoP proof by now, but not yet spent it: the backend is
// asked here, and only its yes lets Keycloak's own refresh go on.
final class TicketRefreshTokenProvider extends DefaultRefreshTokenProvider {

  TicketRefreshTokenProvider(KeycloakSession session) {
    super(session);
  }

  @Override
  public boolean supports(InitialRefreshTokenContext initialRefreshTokenCtx) {
    return false;
  }

  @Override
  public boolean supports(RefreshTokenContext ctx) {
    return super.supports(ctx)
        && ctx.grantContext().getClient().getAttribute(VERIFY_URL_ATTRIBUTE) != null;
  }

  @Override
  public TokenManager.AccessTokenResponseBuilder refreshAccessToken(RefreshTokenContext ctx)
      throws OAuthErrorException {
    RefreshToken old = ctx.oldRefreshToken();
    AccessToken.Confirmation cnf = old.getConfirmation();
    String subject = old.getSubject();
    String sessionId = old.getSessionId();
    if (cnf == null || cnf.getKeyThumbprint() == null || subject == null || sessionId == null) {
      throw new OAuthErrorException(OAuthErrorException.INVALID_GRANT, "Refresh token not bound");
    }
    RealmModel realm = ctx.grantContext().getRealm();
    ClientModel client = ctx.grantContext().getClient();
    UserSessionModel userSession = session.sessions().getUserSession(realm, sessionId);
    AuthenticatedClientSessionModel clientSession =
        userSession == null
            ? null
            : userSession.getAuthenticatedClientSessionByClient(client.getId());
    if (clientSession == null) {
      throw new OAuthErrorException(OAuthErrorException.INVALID_GRANT, "Session not active");
    }
    if (spent(ctx, realm, old, clientSession)) {
      // Keycloak's own check, under its refresh lock, refuses the token and ends the session.
      super.refreshAccessToken(ctx);
      throw new OAuthErrorException(OAuthErrorException.INVALID_GRANT, "Refresh token spent");
    }

    String url = client.getAttribute(VERIFY_URL_ATTRIBUTE);
    TokenSession tokenSession;
    try {
      tokenSession =
          new TicketBackend(session)
              .verify(url, subject, sessionId, backendKey(userSession, cnf.getKeyThumbprint()));
    } catch (TicketRefusedException e) {
      throw new OAuthErrorException(OAuthErrorException.INVALID_GRANT, "Session refused");
    } catch (BackendUnavailableException e) {
      throw new CorsErrorResponseException(
          ctx.grantContext().getCors(),
          OAuthErrorException.TEMPORARILY_UNAVAILABLE,
          "Try again later",
          Response.Status.SERVICE_UNAVAILABLE);
    }
    ClaimNotesUtils.write(userSession, tokenSession.claims());
    return super.refreshAccessToken(ctx);
  }

  @Override
  protected void validateTokenReuseForRefresh(
      KeycloakSession session,
      RealmModel realm,
      RefreshToken refreshToken,
      TokenManager.TokenValidation validation,
      TokenManager tokenManager)
      throws OAuthErrorException {
    try {
      super.validateTokenReuseForRefresh(session, realm, refreshToken, validation, tokenManager);
    } catch (OAuthErrorException e) {
      new TicketBackend(session)
          .revoke(
              validation
                  .clientSessionCtx
                  .getClientSession()
                  .getClient()
                  .getAttribute(REVOKE_URL_ATTRIBUTE),
              refreshToken.getSubject(),
              refreshToken.getSessionId(),
              backendKey(
                  validation.userSession, refreshToken.getConfirmation().getKeyThumbprint()));
      throw e;
    }
  }

  // A session opened on the sign-in page is the backend's by the page's key, not the app's.
  private static String backendKey(UserSessionModel userSession, String appKey) {
    String pageKey = userSession.getNote(KEY_NOTE);
    return pageKey == null ? appKey : pageKey;
  }

  // Read only and without Keycloak's refresh lock, so it only saves the backend a call: a reuse
  // that races past it is still caught by Keycloak's own check above.
  private boolean spent(
      RefreshTokenContext ctx,
      RealmModel realm,
      RefreshToken old,
      AuthenticatedClientSessionModel clientSession) {
    if (!realm.isRevokeRefreshToken()) {
      return false;
    }
    try {
      ctx.tokenManager().validateTokenReuse(session, realm, old, clientSession, false);
      return false;
    } catch (OAuthErrorException e) {
      return true;
    }
  }
}
