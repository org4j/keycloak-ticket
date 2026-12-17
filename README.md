# keycloak-ticket

A Keycloak extension for apps whose sign-in is decided by a backend of their own. The backend gives the
app a one-time ticket; the app trades it at Keycloak for tokens bound to its DPoP key; and before each
refresh token is spent, Keycloak asks the backend again whether the session may go on.

Built and tested on Keycloak 26.8.2.

## The handshake

Three `POST`s from Keycloak to the backend, JSON. Redeem and verify get the same answer.

| Call | Body | When |
|---|---|---|
| redeem | `{"ticket", "keyThumbprint"}` | the app sends `grant_type=urn:org4j:params:oauth:grant-type:ticket` with `ticket` and a DPoP proof |
| verify | `{"subject", "sessionId", "keyThumbprint"}` | the app refreshes, after Keycloak has checked the token and its DPoP proof, before it spends the token |
| revoke | `{"subject", "sessionId", "keyThumbprint"}` | the app shows a refresh token that is already spent; Keycloak refuses it and ends its session, and the backend revokes its own |

A spent refresh token is refused without a verify call. The revoke call's answer changes nothing for the app; a
failure is only logged, at error level.

```json
{ "subject": "…", "sessionId": "…", "claims": { "acr": "2", "device": "…" } }
```

- `subject` becomes the token's `sub`; Keycloak keeps a user with that id and nothing else.
- `sessionId` becomes Keycloak's session id, so the token's `sid` names the backend's own session.
- `claims` are JSON values, copied into the tokens as they are by the mapper
  `oidc-ticket-claims-mapper`; an empty one (`null`) is left out, and each verify replaces them all.
- `keyThumbprint` is the JWK thumbprint of the app's DPoP key (`cnf.jkt`).

| Backend answers | App gets |
|---|---|
| 200 | tokens |
| 4xx | 400 `invalid_grant`; nothing is issued |
| 5xx, or no answer | 503 `temporarily_unavailable`; a refresh token stays unspent |

## Setting it up

1. Run `ghcr.io/org4j/keycloak-ticket:<version>`, Keycloak's own image of the version below with this
   release's jar among its providers; or put the jar in your Keycloak's `providers` folder and build it.
2. On the app's client (public, DPoP-bound tokens on), set the attributes `ticket.redeem-url`,
   `ticket.verify-url` and `ticket.revoke-url` to the backend's three addresses, and add the mapper `oidc-ticket-claims-mapper`
   with "Add to access token" on. A client without `ticket.redeem-url` can't use the grant.
3. Turn on refresh token rotation (`revokeRefreshToken`, reuse 0), so a refresh token works once.

Keycloak calls the backend with its own HTTP client: its truststore (`truststore-paths`) checks the
backend, and for mutual TLS its client certificate comes from the options
`spi-connections-http-client--default--client-keystore`, `…--client-keystore-password` and
`…--client-key-password`. That client has a 5-second timeout and no retries by default.

The refresh check plugs into Keycloak's refresh-token SPI, which Keycloak marks internal: test each
Keycloak upgrade before taking it.

## Build

```bash
./gradlew check   # the integration tests start Keycloak in Docker with this jar
```
