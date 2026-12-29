package io.github.org4j.keycloakticket;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.jspecify.annotations.Nullable;

@JsonInclude(JsonInclude.Include.NON_NULL)
record TicketRequest(String ticket, String keyThumbprint, @Nullable String app) {}
