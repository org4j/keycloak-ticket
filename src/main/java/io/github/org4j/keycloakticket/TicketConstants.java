package io.github.org4j.keycloakticket;

public final class TicketConstants {

  public static final String GRANT_TYPE = "urn:org4j:params:oauth:grant-type:ticket";
  public static final String TICKET_PARAM = "ticket";
  public static final String TAKE_URL_ATTRIBUTE = "ticket.take-url";
  public static final String CHECK_URL_ATTRIBUTE = "ticket.check-url";
  public static final String END_URL_ATTRIBUTE = "ticket.end-url";
  public static final String MAPPER_ID = "oidc-ticket-claims-mapper";
  static final String GRANT_SHORTCUT = "tk";
  static final String REFRESH_PROVIDER_ID = "ticket";
  static final String AUTH_METHOD = "ticket";
  static final int REFRESH_PROVIDER_ORDER = 1;
  static final String CLAIM_NOTE_PREFIX = "ticket.claim.";

  private TicketConstants() {}
}
