package io.github.org4j.keycloakticket;

import static io.github.org4j.keycloakticket.TicketConstants.MAPPER_ID;

import java.util.ArrayList;
import java.util.List;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.TokenIntrospectionTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

public final class TicketClaimsMapper extends AbstractOIDCProtocolMapper
    implements OIDCAccessTokenMapper, OIDCIDTokenMapper, TokenIntrospectionTokenMapper {

  private final List<ProviderConfigProperty> configProperties = new ArrayList<>();

  public TicketClaimsMapper() {
    OIDCAttributeMapperHelper.addIncludeInTokensConfig(configProperties, TicketClaimsMapper.class);
  }

  @Override
  public String getId() {
    return MAPPER_ID;
  }

  @Override
  public String getDisplayType() {
    return "Ticket claims";
  }

  @Override
  public String getDisplayCategory() {
    return TOKEN_MAPPER_CATEGORY;
  }

  @Override
  public String getHelpText() {
    return "Puts the claims the ticket backend answered with into the tokens.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return configProperties;
  }

  @Override
  protected void setClaim(
      IDToken token,
      ProtocolMapperModel mappingModel,
      UserSessionModel userSession,
      KeycloakSession keycloakSession,
      ClientSessionContext clientSessionCtx) {
    token.getOtherClaims().putAll(ClaimNotesUtils.read(userSession));
  }
}
