---
'@seamless-auth/oidc-provider': patch
---

Edge hardening:

- A declined consent removes the grant made for that authorization alone, and a grant made for a third-party or native client lasts only as long as the consent or confirmation page until the user agrees. Neither leaves the user counted as using the client.
- Pushed authorization requests (`/request`, RFC 9126) are configured explicitly rather than by library default, and are documented and tested: client authentication, PKCE and exact redirect URIs apply as at `/authorize`, and a `request_uri` is bound to its client and spent with its code.
- Hosted page rendering no longer reads `$` patterns in reflected values as replacement patterns.
