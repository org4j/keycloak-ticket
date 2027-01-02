# keycloak-ticket

A Keycloak extension for apps whose sign-in is decided by a backend of their own. The backend gives the
app a one-time ticket; the app trades it at Keycloak for tokens bound to its DPoP key; and before each
refresh token is spent, Keycloak asks the backend again whether the session may go on. A web app may instead
send its user to the backend's own sign-in page through Keycloak's standard authorization code flow.

Built and tested on Keycloak 26.8.2.

## The handshake

Three `POST`s from Keycloak to the backend, JSON. Redeem and verify get the same answer.

| Call | Body | When |
|---|---|---|
| redeem | `{"ticket", "keyThumbprint"}` | the app sends `grant_type=urn:org4j:params:oauth:grant-type:ticket` with `ticket` and a DPoP proof |
| redeem | `{"ticket", "keyThumbprint", "app"}` | the sign-in page sends the user back with a ticket; `app` is the client the user signs in to |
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

## Signing in on the backend's page

1. The app starts the authorization code flow. Keycloak sends the browser to the client's `ticket.sign-in-url`
   with `#app=<client id>&action=<address>`.
2. The page signs the user in with the backend and posts a form to `action`: `ticket`, and in `dpop` a proof for
   `POST` and that address made with the page's key. To give up, it posts `cancel=true`: the app gets
   `access_denied`.
3. Keycloak redeems the ticket and sends the browser back to the app, which trades the code for tokens bound to
   its own key.

Refused, or with the backend down, the browser is back on the page with `error=refused` or `error=unavailable`
and a new `action`. The backend's session stays the page's: verify and revoke name the page's key, not the app's.
Keycloak keeps one such sign-in per browser, so a second app's ends the first's.

When the user signs out of the app, Keycloak tells the backend with OpenID Connect Back-Channel Logout.

## Setting it up

1. Run `ghcr.io/org4j/keycloak-ticket:<version>`, Keycloak's own image of the version below with this
   release's jar among its providers; or put the jar in your Keycloak's `providers` folder and build it.
2. On the app's client (public, DPoP-bound tokens on), set the attributes `ticket.redeem-url`,
   `ticket.verify-url` and `ticket.revoke-url` to the backend's three addresses, and add the mapper `oidc-ticket-claims-mapper`
   with "Add to access token" on. A client without `ticket.redeem-url`, or with
   `ticket.sign-in-url`, can't use the grant: the page's sign-in names the app to the backend, the grant doesn't.
3. For the sign-in page, make a browser flow with the one step `ticket-sign-in-page` and give it to the client;
   set `ticket.sign-in-url` to the page and `backchannel.logout.url` to the backend's address for sign-outs; and
   turn off the realm's required action `VERIFY_PROFILE`, since Keycloak keeps no profile to complete.
4. Turn on refresh token rotation (`revokeRefreshToken`, reuse 0), so a refresh token works once.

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
