package io.github.org4j.keycloakticket;

class TicketRefusedException extends RuntimeException {

  private static final long serialVersionUID = 1L;

  TicketRefusedException(int status) {
    super("The backend refused with " + status);
  }
}
