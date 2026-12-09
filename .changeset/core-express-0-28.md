---
'@seamless-auth/oidc-provider': patch
---

Depend on `@seamless-auth/core` and `@seamless-auth/express` `^0.28.0`, so an app on the 0.28 line installs one copy of each (#91).

Upgrade note: the 0.28 adapter checks its auth server settings at startup. With `NODE_ENV=production`, which the Docker image sets, the service now refuses to start when `SEAMLESS_API_URL` is plain http to a host other than `localhost`, `127.0.0.1` or `[::1]`. A deployment that reaches the API by an internal name such as `http://auth-api:5312` must switch that URL to https before it upgrades. Service tokens and the JWKS travel over it.

The hosted pages also pick up the 0.28 adapter fixes: `/auth/users/me` passes a rate limit or an API outage through instead of answering 401, so the pages no longer treat an outage as a sign-out, logout always clears the session cookies, and every auth route answers with `Cache-Control: no-store`.
