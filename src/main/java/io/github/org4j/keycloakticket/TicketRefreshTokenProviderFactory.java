package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.REFRESH_PROVIDER_ID;
import static io.github.org4j.keycloakticket.TicketConstants.REFRESH_PROVIDER_ORDER;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProviderFactory;

public final class TicketRefreshTokenProviderFactory implements RefreshTokenProviderFactory {

  @Override
  public RefreshTokenProvider create(KeycloakSession session) {
    return new TicketRefreshTokenProvider(session);
  }

  @Override
  public String getId() {
    return REFRESH_PROVIDER_ID;
  }

  @Override
  public int order() {
    return REFRESH_PROVIDER_ORDER;
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
