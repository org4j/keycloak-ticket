package io.github.org4j.keycloakticket;

record CheckRequest(String subject, String sessionId, String keyThumbprint) {}
