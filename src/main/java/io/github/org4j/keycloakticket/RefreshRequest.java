package io.github.org4j.keycloakticket;

record RefreshRequest(String subject, String sessionId, String keyThumbprint) {}
