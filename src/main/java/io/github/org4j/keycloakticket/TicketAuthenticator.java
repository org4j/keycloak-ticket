package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.CANCEL_PARAM;
import static io.github.org4j.keycloakticket.TicketConstants.DPOP_PARAM;
import static io.github.org4j.keycloakticket.TicketConstants.KEY_NOTE;
import static io.github.org4j.keycloakticket.TicketConstants.REDEEM_URL_ATTRIBUTE;
import static io.github.org4j.keycloakticket.TicketConstants.SIGN_IN_URL_ATTRIBUTE;
import static io.github.org4j.keycloakticket.TicketConstants.TICKET_PARAM;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.common.VerificationException;
import org.keycloak.events.Errors;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.representations.dpop.DPoP;
import org.keycloak.services.util.DPoPUtil;

// The user signs in on the backend's own page, which comes back with a ticket. The page is told
// where
// to send it in the fragment, so the address never reaches a server's log.
@Slf4j
final class TicketAuthenticator implements Authenticator {

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    ClientModel client = context.getAuthenticationSession().getClient();
    if (client.getAttribute(SIGN_IN_URL_ATTRIBUTE) == null
        || client.getAttribute(REDEEM_URL_ATTRIBUTE) == null) {
      log.error(
          "Client {} needs {} and {} to sign users in",
          client.getClientId(),
          SIGN_IN_URL_ATTRIBUTE,
          REDEEM_URL_ATTRIBUTE);
      context.failure(AuthenticationFlowError.INTERNAL_ERROR);
      return;
    }
    context.challenge(signInPage(context, null));
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
    if (form.containsKey(CANCEL_PARAM)) {
      context.cancelLogin();
      return;
    }
    String ticket = form.getFirst(TICKET_PARAM);
    if (ticket == null || ticket.isBlank()) {
      refuse(context, "Missing ticket");
      return;
    }
    // A page can't set a header on a form it sends, so its proof comes as a field.
    DPoP proof;
    try {
      proof =
          new DPoPUtil.Validator(context.getSession())
              .request(context.getHttpRequest())
              .dPoP(form.getFirst(DPOP_PARAM))
              .validate();
    } catch (VerificationException e) {
      refuse(context, "DPoP proof refused: " + e.getMessage());
      return;
    }

    ClientModel client = context.getAuthenticationSession().getClient();
    TokenSession tokenSession;
    try {
      tokenSession =
          new TicketBackend(context.getSession())
              .redeem(
                  client.getAttribute(REDEEM_URL_ATTRIBUTE),
                  ticket,
                  proof.getThumbprint(),
                  client.getClientId());
    } catch (TicketRefusedException e) {
      refuse(context, "Ticket refused");
      return;
    } catch (BackendUnavailableException e) {
      context.getEvent().error(Errors.IDENTITY_PROVIDER_ERROR);
      context.failureChallenge(
          AuthenticationFlowError.INTERNAL_ERROR, signInPage(context, TicketConstants.UNAVAILABLE));
      return;
    }

    TicketSessions sessions = new TicketSessions(context.getSession(), context.getRealm());
    UserModel user = sessions.findOrAddUser(tokenSession.subject());
    if (!user.isEnabled()) {
      context.getEvent().user(user);
      refuse(context, "User disabled");
      return;
    }
    UserSessionModel userSession = sessions.open(user, tokenSession);
    // The app's tokens are bound to the app's own key; the backend knows the session by the page's.
    userSession.setNote(KEY_NOTE, proof.getThumbprint());
    context.setUser(user);
    context.attachUserSession(userSession);
    context.success();
  }

  private static void refuse(AuthenticationFlowContext context, String reason) {
    context.getEvent().detail("reason", reason).error(Errors.INVALID_USER_CREDENTIALS);
    context.failureChallenge(
        AuthenticationFlowError.INVALID_CREDENTIALS, signInPage(context, TicketConstants.REFUSED));
  }

  private static Response signInPage(AuthenticationFlowContext context, @Nullable String error) {
    ClientModel client = context.getAuthenticationSession().getClient();
    StringBuilder fragment =
        new StringBuilder("app=")
            .append(encode(client.getClientId()))
            .append("&action=")
            .append(encode(context.getActionUrl(context.generateAccessCode()).toString()));
    if (error != null) {
      fragment.append("&error=").append(error);
    }
    return Response.seeOther(
            URI.create(client.getAttribute(SIGN_IN_URL_ATTRIBUTE) + "#" + fragment))
        .build();
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return true;
  }

  @Override
  public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

  @Override
  public void close() {}
}
