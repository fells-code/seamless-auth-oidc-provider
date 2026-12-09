# Seamless Auth OpenID Provider

The OpenID Provider for [Seamless Auth](https://seamlessauth.com). Any app that speaks OpenID
Connect (Grafana, GitLab, Argo CD, Auth.js and the rest) can sign users in with Seamless Auth
through this service, with no Seamless SDK.

It is the public "login edge" in front of a private Seamless Auth API:

```
any OIDC app ──► seamless-auth-oidc-provider (public: OIDC endpoints, hosted pages, cookies)
                      │   service token, like any adapter
                      ▼
               Seamless Auth API (private, no cookies) ── Postgres
```

- Built on [`oidc-provider`](https://github.com/panva/node-oidc-provider) 9.x.
- Holds no private keys and no database. The API signs every token after checking its claims,
  and stores all provider state.
- Follows the API's key rotation without a restart. It re-reads the API's keys every five
  minutes (`signingKeyRefreshMs` when embedded), and at once when the API refuses a key as
  unknown, so at most the request that meets a rotation fails. `/jwks` serves the current set.
  Rotating to a key with another algorithm still needs a restart.
- Code flow with PKCE (a confidential client can be opted out, and then sends `nonce` unless that is waived too), refresh rotation always on, `private_key_jwt` for confidential
  clients, and shared secrets only for clients opted in on the API.

The design is in
[ADR 0001](https://github.com/fells-code/seamless-auth-api/blob/main/docs/adr/0001-openid-provider.md).

> **Status:** under construction for Seamless Auth v0.21. Discovery, the authorization code
> flow with PKCE, userinfo and the hosted login and consent pages work. The remaining grants
> land in the open [issues](https://github.com/fells-code/seamless-auth-oidc-provider/issues).

## Requirements

- Node 22 or newer.
- A Seamless Auth API with the provider enabled (`oidc_provider_enabled`), `oidc_issuer` set
  to this service's public URL, and the provider signing keys (`OIDC_JWKS_*`) configured.
- This service's hostname must be the API's `rpid` or a subdomain of it, so passkeys work on the
  hosted pages.
- HTTPS. Provider cookies are `__Host-` cookies, which browsers only accept over TLS.

## Run it on your laptop

[`local/README.md`](local/README.md) goes from nothing to a passkey sign-in on the hosted page and a
JWT access token for your own API on one page: a compose file with the API, Postgres and this
service behind local TLS, generated keys, and a seed for the clients and the resource. The
production checks stay on.

## Run the image

```bash
docker run -p 5314:5314 --env-file .env ghcr.io/fells-code/seamless-auth-oidc-provider:latest
```

## Configuration

| Variable                          | Required | Description                                                                                                                                                                                                                                                                                              |
| --------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SEAMLESS_API_URL`                | yes      | The private API, as this service reaches it. Under `NODE_ENV=production`, which the Docker image sets, it must be https unless the host is `localhost`, `127.0.0.1` or `[::1]`.                                                                                                                          |
| `SEAMLESS_API_ISSUER`             | no       | The API's `ISSUER`, when it differs from `SEAMLESS_API_URL`.                                                                                                                                                                                                                                             |
| `SEAMLESS_OIDC_SERVICE_TOKEN`     | yes      | This service's own service token secret, `SEAMLESS_OIDC_SERVICE_TOKEN` on the API. It must differ from the adapters' `SEAMLESS_SERVICE_TOKEN`, which this service never holds. At least 32 characters.                                                                                                   |
| `SEAMLESS_JWKS_KID`               | no       | The `kid` on the service tokens this service signs.                                                                                                                                                                                                                                                      |
| `SEAMLESS_COOKIE_SECRET`          | yes      | Signs the first-party session cookies. At least 32 characters.                                                                                                                                                                                                                                           |
| `OIDC_COOKIE_KEYS`                | yes      | Comma-separated provider cookie keys. The first signs, the rest verify.                                                                                                                                                                                                                                  |
| `TRUST_PROXY`                     | no       | The proxies in front of this service, as Express's `trust proxy`: the number of hops (`2` for a CDN in front of a load balancer), or a comma-separated list of proxy addresses and subnets (`10.0.0.0/8, 172.16.0.5`). `true` means one hop. Defaults to `false`. See [Behind a proxy](#behind-a-proxy). |
| `RATE_LIMIT_AUTHORIZE`            | no       | Requests a minute one client address may make to `/authorize`, per instance. Defaults to `120`. `0` turns the limit off. See [Rate limits](#rate-limits).                                                                                                                                                |
| `RATE_LIMIT_DEVICE_AUTHORIZATION` | no       | The same for `/device/auth`. Defaults to `30`.                                                                                                                                                                                                                                                           |
| `RATE_LIMIT_PUSHED_AUTHORIZATION` | no       | The same for `/request` (pushed authorization requests). Defaults to `120`.                                                                                                                                                                                                                              |
| `RATE_LIMIT_TOKEN`                | no       | The same for `/token`. Defaults to `600`.                                                                                                                                                                                                                                                                |
| `PORT`                            | no       | Defaults to `5314`.                                                                                                                                                                                                                                                                                      |

### Rate limits

`/authorize`, `/device/auth`, `/request` and `/token` answer callers nobody has signed in yet,
and each request can store a record through the API. They are limited per client address, so
one caller cannot spend the API's ceilings for everyone else. An IPv6 client counts by its
/56. The address is the one `TRUST_PROXY` resolves, and the same address goes to the API in
`x-seamless-client-ip`, where the provider storage and signing limits count each client too.
A refused request gets `429` with `Retry-After`. The counters are per instance.

### Behind a proxy

The client IP this service forwards to the API decides who shares its per-IP rate limits and
lockouts, and Express reads it from `X-Forwarded-For` through `TRUST_PROXY`. Set it to the
proxies actually in front of this service: with too few hops every user arrives as the CDN
node, and with too many the client picks its own address. A list of addresses and subnets
holds even when the number of hops varies.

Make the container port reachable only through the proxy. A client that can reach it directly
writes the last `X-Forwarded-For` entry and `X-Forwarded-Proto` and `X-Forwarded-Host`
itself, and that address goes to the API under this service's token.

The issuer comes from the API (`oidc_issuer`), not from this service's environment. The service
answers only requests for the issuer's own scheme and host, and refuses to start when the API
has the provider disabled or speaks a different version of the `/oidc/*` contract.

## Endpoints

| Path                                | What                                              |
| ----------------------------------- | ------------------------------------------------- |
| `/.well-known/openid-configuration` | Discovery                                         |
| `/authorize`, `/token`, `/userinfo` | Authorization code with PKCE, and userinfo        |
| `/request`                          | Pushed authorization requests (RFC 9126)          |
| `/jwks`                             | The provider's public keys, read from the API     |
| `/auth/*`                           | The adapter routes the hosted pages call          |
| `GET /interaction/:uid/details`     | What the current interaction needs, for the pages |
| `POST /interaction/:uid/login`      | Finishes login, or answers `step_up_required`     |
| `POST /interaction/:uid/consent`    | Grants what the client asked for                  |
| `POST /interaction/:uid/abort`      | Returns `access_denied` and drops its grant       |
| `/session/end`                      | RP-initiated logout, confirmed on a hosted page   |
| `/device/auth`, `/device`           | Device authorization grant and its hosted page    |

The interaction routes are for the hosted pages only. A state change needs `Sec-Fetch-Site:
same-origin` or an `Origin` equal to the issuer's, so a page on a sibling subdomain cannot
drive them.

## Step-up (`acr_values`, `max_age`, `prompt=login`)

Discovery lists `acr_values_supported: ["phr", "phrh"]`. `phrh` (a device-bound passkey with
user verification) satisfies a request for `phr`. On every authorization from an existing
session this service reads the session's auth context from the API and decides from what the
API reports, never from its own copy:

- `acr_values` is met when the session's acr ranks at least the weakest value asked for.
- `max_age` is met when the API's `auth_time` is within it, or the user authenticated during
  this request. `prompt=login` needs the latter.

When either falls short, the hosted pages ask the user to confirm it is them on the same
session: a passkey, or an authenticator app code when only freshness is missing on a session
with no acr (an app code never earns an acr). The pages then read the context again and copy
`acr`, `amr` and `auth_time` into the tokens unchanged. If the step-up still falls short, for
example a synced passkey when `phrh` was asked for, the app gets
`unmet_authentication_requirements` rather than a token with a lower acr.

## Access tokens for an API (`resource`)

An app that calls an API of its own asks for a token for it with `resource=<identifier>`
(RFC 8707), using an identifier the API's registry lists under `/admin/resources` and links to
the application under `/admin/applications/:id/resources`. The access token is then an RFC
9068 JWT (`typ: at+jwt`) whose `aud` is that identifier, carrying `client_id`, `sub`, `scope`
and `jti`, with only the scopes the application is allowed there and the resource's own
lifetime. The API checks the same links again before it signs, so an API configured for one
identifier can reject every token minted for another.

A user's token for a resource also carries the session's `acr`, `amr` and `auth_time` (RFC
9068 section 2.2.1), the values the ID token states, and introspection returns them. An API can
then require a recent phishing-resistant sign-in on a route from the token alone, and answer
`insufficient_user_authentication` (RFC 9470) when it falls short. A refreshed token carries the
session's current values, so a step-up shows on the next refresh. The API signs only the values
the session holds, so the edge cannot raise them. Device-flow and client credentials tokens
carry none of the three, and an opaque `/userinfo` token gains nothing.

- A resource the application is not linked to is refused with `invalid_target`.
- An app that named one resource at authorization gets its token without repeating
  `resource` at the token endpoint.
- Without `resource` the access token stays an opaque one for `/userinfo`, as before. A token
  for a resource is not accepted at `/userinfo`.
- First-party apps have the scopes granted with the sign-in. Third-party apps list them on the
  consent page.

## Roles, permissions and custom claims

Two scopes release the authorization claims a first-party Seamless token carries (API ADR 0004
and ADR 0005), under the same names:

| Scope           | Claims                                                                                      |
| --------------- | ------------------------------------------------------------------------------------------- |
| `permissions`   | `roles`, `permissions`, `org_id`, `org_roles`, `org_permissions` (or `permissions_omitted`) |
| `custom_claims` | every custom claim the API resolves for the user and this application                       |

They appear in the ID token and `/userinfo`, and in a user's access token for a resource when the
grant holds the scope (the access token's own `scope` lists only the resource's scopes). The older
`seamless` scope still releases `roles` and `org_id` alone.

- `org_id` and the `org_*` claims name the session's active organization, while the user is still
  a member of it.
- Custom claims come from the user's instance roles, then their roles in the active organization,
  then the application's own set (`/admin/custom-claims/oidc_client/:clientId`), then the
  `pre_token` login hook, a later source winning per name. Reserved names are never released.
- Permission and custom claims share one 1 KiB budget. Over it, the permission claims become
  `"permissions_omitted": true` first (read `GET /users/me/permissions` then), and custom claims
  are dropped whole only when they do not fit beside that marker. Nothing is trimmed in part.
- The API computes every value and signs only what matches its own computation for the session
  and application, so this service cannot add, raise or forge one. A role change shows on the
  next token or refresh. If it lands between this service's read and the API's sign, the API
  refuses with `claims_mismatch` and this service reads the account again and signs once more; a
  second mismatch answers `server_error`.
- Client credentials tokens carry none of them.

## Token lifetimes

An application's own `accessTokenTtlSeconds`, `idTokenTtlSeconds` and `refreshTokenTtlSeconds`
(admin routes) apply to its tokens. Unset ones use the defaults: 600 seconds for access and ID
tokens, 14 days for refresh tokens. An access token for a resource with its own lifetime gets
the shorter of the two. A rotated refresh token for a browser app that cannot bind it to a key
keeps what was left of the one it replaced, whatever the application's lifetime. The grant
behind them lives at least as long as the application's refresh tokens. The API also
ends every record when the first-party session behind it ends.

## Refresh tokens and client credentials

- **Refresh.** A client registered for `refresh_token` gets one with `offline_access`, which
  the library honours only on a request with `prompt=consent` (OpenID Connect Core 11). Refresh
  tokens rotate on every use. A used one presented again revokes the grant and every token
  under it, and the API ends the first-party session it was issued under. Two refreshes
  racing with the same token cannot both rotate: the API's consume says which one marked it
  used, and the other is handled as that same reuse. A refreshed ID token, and a refreshed
  access token for a resource, carry the session's current `acr`, `amr` and `auth_time`, so a
  step-up since the sign-in shows up on the next refresh.
- **Client credentials.** A confidential client registered for `client_credentials` gets an
  RFC 9068 JWT whose `sub` and `client_id` are the client itself, only ever for a resource:
  the one named with `resource`, or the client's only linked resource. Scopes are cut to what
  the client is allowed there. An application with account notices turned on also gets the
  built-in `<issuer>/seamless` resource with `notices:send`, which the API lists for it, for
  `POST /applications/account-notices` on the API.

## Introspection and revocation

`/token/introspection` (RFC 7662) and `/token/revocation` (RFC 7009) are listed in discovery
and take the same client authentication as `/token`.

- **Introspection.** A client may introspect its own tokens. A resource server registers as a
  confidential application linked to its resource, and may then introspect tokens whose `aud`
  is that resource. Any other caller gets `{ "active": false }`. Every answer is read from the
  API's store, so a token whose first-party session has ended is inactive at once.
- **JWT access tokens.** The library keeps no record of a JWT, so this service stores one
  under its `jti` when it is issued and maps a presented JWT back to it, after checking the
  signature against the provider's own keys. The `jti` alone is never accepted as a token.
  A resource server that verifies JWTs locally still accepts one until it expires; one that
  introspects sees revocation immediately.
- **Revocation.** A client revokes its own refresh or access token. Revoking a refresh token
  ends the grant and every token under it, not the user's first-party session, so the user's
  other apps stay signed in. Each revocation is recorded in the API's audit log
  (`token_revoked`).
- **Rate limit.** 1200 requests a minute per client IP across both endpoints, per instance.

## Logout

`/session/end` (OpenID RP-Initiated Logout 1.0) takes `id_token_hint` or `client_id`, and a
`post_logout_redirect_uri` registered for the client. The hosted page asks before anything
ends:

- **Sign out** ends the provider session and the first-party session it was made under
  (through the API's `/oidc/sessions/:id/revoke`, reason `provider_logout`), and clears the
  adapter cookies. Every other app the user signed in to with it is signed out too.
- **Only sign out of** the asking app ends that app's grant and keeps the session.

When the browser has no provider sign-in there is nothing to confirm, and the library ends its
empty provider session without a page. The first-party session and the adapter cookies are
left alone then, so a site that sends a browser to `/session/end` cannot sign it out of the
hosted pages.

Back-channel logout (OpenID Back-Channel Logout 1.0) is sent by the API, not by this service.
The API holds the keys and sees every way a session ends (this logout, admin revoke, sign-out
everywhere, eviction), so a client with a `backchannelLogoutUri` gets a `logout+jwt` token
whichever one it was. Discovery lists `backchannel_logout_supported` and
`backchannel_logout_session_supported`, and ID tokens for such a client carry `sid`.

## Device authorization grant

`/device/auth` (RFC 8628) is for apps that cannot open a browser: TVs, consoles, CLIs. It is
off unless an admin enables the device flow on a first-party application (ADR D10).

- **Codes.** User codes are 8 characters from the RFC's base-20 set (`BCDF-GHJK`), about 34.5
  bits, typed case-insensitively and with or without the dash. They live 10 minutes. The
  device code works once.
- **Polling.** The response carries `interval: 5`. A poll sooner than that gets `slow_down`
  and five more seconds, tracked per device code on each instance.
- **Approval.** `/device` is a hosted page. Before any sign-in, the confirmation page names the
  app, shows the code, and says to continue only on a device you started yourself (RFC 8628
  section 5.4). Every approval signs in again, so a browser that is already signed in still
  confirms with the passkey. Code entry is limited to 10 a minute per address and 600 a
  minute per instance.
- **Assurance.** Device-flow tokens never carry `acr`, `amr` or `auth_time`, after a refresh
  too, and device requests with `acr_values` or `max_age` are refused. The passkey proves who
  approved, not who holds the device. The API refuses all three on any token whose sign request
  names the device grant.

## Security defaults

The configuration is locked to OAuth 2.1 and RFC 9700: the code flow with `S256` PKCE for
every client (unless an admin opts a confidential client out, RFC 9700 section 2.1.1, in
which case it must send `nonce` whenever it asks for an ID token, unless an admin waives
that as well), exact redirect matching (with RFC 8252 loopback ports for native apps), refresh
rotation, `iss` on authorization responses and audience-restricted access tokens. The full
matrix, with the test behind each row, is in [docs/oauth-security.md](docs/oauth-security.md).

## Client authentication

| Client                                    | Authentication                                |
| ----------------------------------------- | --------------------------------------------- |
| Confidential (server-side apps, services) | `private_key_jwt`, each assertion used once   |
| Public (SPA, native, CLI)                 | `none`, with PKCE                             |
| Confidential, opted in to a shared secret | `client_secret_basic` or `client_secret_post` |

Shared secrets are for apps that support nothing else. They need `allow_client_secrets` on
the API (read when this service starts) and a per-client opt-in there. This service never
holds a client's secret: it asks the API to check a presented one, then hands the library a
one-time stand-in for that request. `client_secret_jwt` and HS\* algorithms are never offered.

## Hosted pages

The login and consent pages are a SPA in `ui/`, built on `@seamless-auth/react` and shipped
in `dist/ui`. They sign users in through this service's own adapter routes (`/auth/*`), the
same way any Seamless app does, then finish the OIDC interaction.

Only the adapter routes these pages call are served (`HOSTED_AUTH_ROUTES` in
`src/hostedAuthRoutes.ts`): sign-in, registration, one-time codes, magic links, social sign-in,
step-up, authenticator apps, recovery codes and account recovery. Everything else answers
`404`, including the adapter's `/admin/*`, `/internal/*` and admin `/system-config/*` routes,
account management (`/sessions`, `/users/delete`, `/users/credentials`, `/organizations`,
`/logout`), and any route the API's adapter manifest adds later. Serve those from your own
backend's adapter, not from the issuer's origin.

- **Methods.** Every method the API has enabled in `login_methods`, through the SDK's bundled
  screens. A recovery session goes to enrollment before it can finish a sign-in.
- **Consent.** First-party clients have consent implied. Third-party clients see the client
  name, the host they are sent back to and the requested scopes, on every authorization.
- **Native apps.** Any program on a device can listen on a loopback port or claim a private-use
  scheme, so every request from a native client (`application_type: native`), first-party
  included, waits for the user to click "Continue to <app>" (RFC 8252 section 8.6). The card names
  the client and the account, as `account.identifier` (an email or phone number) from
  `GET /interaction/:uid/details`, and that field is `null` unless this browser is signed in as the
  interaction's account and the API can describe it. With no account to name, the page offers only
  Cancel. The consent route refuses a native prompt with `403 confirmation_required` unless the
  page sends `{ "confirmed": true }` from that click. Device-flow approvals are confirmed on the
  device pages instead, before sign-in, so those name the client and the user code only.
- **Custom pages.** `hosted_ui` only brands these pages. If you replace them with your own (the
  `uiDir` option), your confirmation must do the same: show `account.identifier` beside the client
  name as text, send `{ "confirmed": true }` only from a real click, and not offer to continue when
  `account` is `null`. The edge cannot check any of this for you.
- **Branding.** The app name comes from the API's config each time a page is served, so a
  config change needs no build and no restart.
- **Headers.** A strict CSP (`script-src 'self'`, styles from this origin or with the
  response's nonce, `frame-ancestors 'none'`), `no-store`, `nosniff` and `no-referrer`.

Every cookie this service sets is `__Host-` (host-only, `Secure`, `Path=/`), so serve it over
HTTPS, including in development: the library refuses to set a `Secure` cookie on a plain
HTTP request.

## Embed in an Express app

```ts
import express from 'express';
import { createOidcEdge } from '@seamless-auth/oidc-provider';

const edge = await createOidcEdge({
  apiUrl: process.env.SEAMLESS_API_URL!,
  serviceSecret: process.env.SEAMLESS_OIDC_SERVICE_TOKEN!,
  cookieKeys: process.env.OIDC_COOKIE_KEYS!.split(','),
  adapterCookieSecret: process.env.SEAMLESS_COOKIE_SECRET!,
  trustProxy: true,
});

const app = express();
app.set('trust proxy', 1);
app.use(edge.router);
app.listen(5314);
```

Mount `edge.router` at the root of the app that serves the issuer's origin.

## Development

```bash
nvm use
npm ci
npm run typecheck && npm run lint && npm run format:check && npm run coverage && npm run build
```

See [AGENTS.md](AGENTS.md) for the repo's standards and [RELEASES.md](RELEASES.md) for releases.

## License

Apache-2.0. See [LICENSE](LICENSE).
