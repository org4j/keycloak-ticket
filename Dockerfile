# Keycloak's own image with this extension among its providers: what identity-infra runs.
# KEYCLOAK_VERSION is the catalog's (./gradlew -q keycloakVersion); ./gradlew imageContext puts this file
# and the jar together in build/image.
ARG KEYCLOAK_VERSION
FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}
COPY keycloak-ticket.jar /opt/keycloak/providers/
