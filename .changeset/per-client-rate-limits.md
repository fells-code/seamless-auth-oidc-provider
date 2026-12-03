---
'@seamless-auth/oidc-provider': patch
---

`/authorize`, `/device/auth`, `/request` and `/token` are now rate limited per client address, ahead of the provider library. The defaults are 120, 30, 120 and 600 requests a minute per instance, and each can be changed with `RATE_LIMIT_AUTHORIZE`, `RATE_LIMIT_DEVICE_AUTHORIZATION`, `RATE_LIMIT_PUSHED_AUTHORIZATION` and `RATE_LIMIT_TOKEN` (or the `rateLimits` option of `createOidcEdge`), where `0` turns one off. The address is the one `TRUST_PROXY` resolves, and IPv6 clients now count by /56 for these limits and the existing ones.
