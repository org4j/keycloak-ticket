package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.CHECK_URL_ATTRIBUTE;

import jakarta.ws.rs.core.Response;
import org.keycloak.OAuthErrorException;
import org.keycloak.models.KeycloakSession;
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
        && ctx.grantContext().getClient().getAttribute(CHECK_URL_ATTRIBUTE) != null;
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
    UserSessionModel userSession =
        session.sessions().getUserSession(ctx.grantContext().getRealm(), sessionId);
    if (userSession == null) {
      throw new OAuthErrorException(OAuthErrorException.INVALID_GRANT, "Session not active");
    }

    String url = ctx.grantContext().getClient().getAttribute(CHECK_URL_ATTRIBUTE);
    TicketAnswer answer;
    try {
      answer = new TicketBackend(session).check(url, subject, sessionId, cnf.getKeyThumbprint());
    } catch (TicketRefusedException e) {
      throw new OAuthErrorException(OAuthErrorException.INVALID_GRANT, "Session refused");
    } catch (BackendUnavailableException e) {
      throw new CorsErrorResponseException(
          ctx.grantContext().getCors(),
          OAuthErrorException.TEMPORARILY_UNAVAILABLE,
          "Try again later",
          Response.Status.SERVICE_UNAVAILABLE);
    }
    ClaimNotesUtils.write(userSession, answer.claims());
    return super.refreshAccessToken(ctx);
  }
}
