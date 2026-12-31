package io.github.org4j.keycloakticket;

public final class TicketConstants {

  public static final String GRANT_TYPE = "urn:org4j:params:oauth:grant-type:ticket";
  public static final String TICKET_PARAM = "ticket";
  public static final String REDEEM_URL_ATTRIBUTE = "ticket.redeem-url";
  public static final String VERIFY_URL_ATTRIBUTE = "ticket.verify-url";
  public static final String REVOKE_URL_ATTRIBUTE = "ticket.revoke-url";
  public static final String SIGN_IN_URL_ATTRIBUTE = "ticket.sign-in-url";
  public static final String DPOP_PARAM = "dpop";
  public static final String CANCEL_PARAM = "cancel";
  public static final String AUTHENTICATOR_ID = "ticket-sign-in-page";
  public static final String MAPPER_ID = "oidc-ticket-claims-mapper";
  static final String GRANT_SHORTCUT = "tk";
  static final String REFRESH_PROVIDER_ID = "ticket";
  static final String AUTH_METHOD = "ticket";
  static final int REFRESH_PROVIDER_ORDER = 1;
  static final String REFUSED = "refused";
  static final String UNAVAILABLE = "unavailable";
  static final String KEY_NOTE = "ticket.key";
  static final String CLAIM_NOTE_PREFIX = "ticket.claim.";

  private TicketConstants() {}
}
