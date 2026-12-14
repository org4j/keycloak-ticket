package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.GRANT_SHORTCUT;
import static io.github.org4j.keycloakticket.TicketConstants.GRANT_TYPE;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.oidc.grants.OAuth2GrantType;
import org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory;

public final class TicketGrantTypeFactory implements OAuth2GrantTypeFactory {

  @Override
  public OAuth2GrantType create(KeycloakSession session) {
    return new TicketGrantType();
  }

  @Override
  public String getId() {
    return GRANT_TYPE;
  }

  @Override
  public String getShortcut() {
    return GRANT_SHORTCUT;
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
