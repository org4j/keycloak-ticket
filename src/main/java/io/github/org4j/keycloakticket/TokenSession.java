package io.github.org4j.keycloakticket;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.Map;

@JsonIgnoreProperties(ignoreUnknown = true)
record TokenSession(String subject, String sessionId, Map<String, JsonNode> claims) {}
