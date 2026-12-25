# Cloud Identity actual frontend and server continuation (detached)

Build the dedicated issuer UI with npx vite build --config
vite.config.cloud-identity.ts. Serve its dist-cloud-identity/cloud-identity.html
on the exact issuer's /sign-in and /consent paths and dist-cloud-identity/assets
under /identity-ui/assets. This entry reuses existing AuthDialog and
OAuthConsentPage; their extra callback/property are opt-in, preserving
normal DiamondBot behavior. The standalone UI opens a credential form only
after an actual signed pending authorization is accepted by the issuer.
The candidate public Cloud host remains hard-disabled in the detached worker.

The local HTTPS fixture tests real UI and server with disposable DB, no real
credentials. Pending state is a short-lived hash in the additive migration
001_pending_continuation.sql (kept outside the ordinary migration directory).
Original provider-signed authorize request is strictly validated to the one
registered fixture callback and PKCE/state/nonce, stored server-side with
Secure/HttpOnly/Strict host-only cookie, prior cookie replacement, expiry,
1000-row cap and single atomic consume. No open redirect, credential collection
in relying product, token leakage or trusted device bypass. No real device proof
is mocked as live: public candidate auth and identity routes return 503.
Before lifting the hard guard, integrate reviewed trusted-device proof at
issuer authorize/consent/token, not merely resume (direct requests must also
fail closed), and verify a separately scoped Cloud member continuity mapping.
The current live Bot issuer stays untouched. No actual new auth resource,
database, key export, account, public binding, domain change or signup enabled.
