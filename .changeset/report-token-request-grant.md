---
'@seamless-auth/oidc-provider': minor
---

The service now tells the API the grant of each token request it signs for. A refresh is reported as `refresh_token`, with the sign-in grant it continues in `originGrantType`, instead of as the grant it continues. This speaks `/oidc/*` contract version 4 (`@seamless-auth/types` 0.41), so it needs a Seamless Auth API on contract 4 and refuses to start against an older one. Upgrade the API and this service together.
