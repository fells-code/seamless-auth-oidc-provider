---
'@seamless-auth/oidc-provider': minor
---

The issuer's origin now serves only the first-party adapter routes the hosted pages call under `/auth/*` (listed in `HOSTED_AUTH_ROUTES`).

**Breaking:** every other adapter route answers `404` on the edge. That covers `/admin/*`, `/internal/*`, the admin `/system-config/*` routes, account management (`/sessions`, `/users/delete`, `/users/credentials`, `/users/me/permissions`, `/organizations`, `/logout`, `/logout/all`, `/totp/disable`, `/step-up/status`, `/recovery/requests`, `/registration/phone`) and any route the API's adapter manifest adds. Serve those from your own backend's adapter. Custom hosted pages (`uiDir`) that call any of them need the same change.
