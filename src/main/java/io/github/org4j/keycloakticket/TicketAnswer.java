package io.github.org4j.keycloakticket;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.Map;

@JsonIgnoreProperties(ignoreUnknown = true)
record TicketAnswer(String subject, String sessionId, Map<String, String> claims) {}
