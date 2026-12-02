---
'@seamless-auth/oidc-provider': patch
---

The hosted step-up page offers "Sign in again" when the API answers `step_up_unavailable`. A
passkey enrolled during the current sign-in cannot step that sign-in up, so the page used to show
a passkey error with only Cancel. Signing in again with that passkey meets the app's requirement.
