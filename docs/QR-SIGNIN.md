# DIAMOND QR sign-in — staged native trusted-device authorization

A QR is **not a credential**. The requester receives a random 43-character opaque request reference, a four-digit matching number, and a separate random 256-bit requester proof in a Secure HttpOnly host-only SameSite=Strict cookie (five minutes). QR encodes only the fixed Cloud route `https://diamondcloud.pages.dev/apps/account/qr/#request=<reference>`; no username, account ID, password, bearer, requester proof, matching number or destination. The fragment is cleared by scanner UI immediately, no browser token storage, and the scanner may query the opaque reference only through the authenticated Cloud gateway.

Only a genuinely authenticated, currently enrolled, server-verified native trusted device may inspect and approve. Scanner shows coarse requester browser/device label and matching number; compare this explicitly with the device trying to sign in, and decline unexpected requests. Device label is advisory, derived from coarse UA enum (no raw UA or device fingerprint retained). Approval needs an explicit click and a fresh challenge signed by the existing Cloud passkey with enforced user verification and exact relying-party ID/origin. QR scanning alone never grants access. Legacy accounts without separately enrolled native passkey cannot approve QR; no fallback to email, password, unverified claims or ordinary non-enrolled sessions. First account creation remains the separate verified device-proof process.

After approval the **same requester cookie** must make a one-time redemption. Server atomically validates pending request, still-valid approval, request expiry, current approver session/trusted account, native credential and policy epoch, then consumes before creating the genuine Better Auth signed ordinary session. Requester is **not** enrolled as a trusted device automatically. Existing verified OAuth authorization continuation remains in initiating app; QR endpoints never receive or store a redirect or callback URL. An approved request cannot be redeemed after expiration, denial, cancellation, replay or approving session revocation before redemption. Recovery or credential rotation invalidates approval via policy epoch/key. No codes are posted to personal Mail or notifications as part of QR approval.

## Prerequisites

Migration `0026_identity_qr_signin.sql` (identity DB additive), explicit Worker flag `DIAMOND_QR_SIGNIN_ENABLED=1`, dedicated server-only 32-byte hex secret `DIAMOND_QR_SIGNIN_SECRET` (64 hex chars), dedicated `DIAMOND_QR_EDGE_LIMITER` (60/min, namespace 2026122506), and existing enabled native/trusted identity flags/secrets/bindings. Missing prerequisites fail closed. Default off. Do not use real user data or activate until reviewed gateway and physical-device validation.

## Same-origin Cloud API (Worker /api prefix)

- GET /identity/qr-capability -> {qrEnabled:true|false}; off explicit false, enabled but missing config 503.
- POST /identity/qr/start {} -> {requestId,matchingNumber,expiresAt}, only `__Host-diamond-qr-requester` cookie Max-Age=300 HttpOnly Secure Strict Path=/; no standard login. A new start cancels previous request from the same cookie.
- GET /identity/qr/status -> {state:'pending'|'approved'|'denied'|'expired',matchingNumber,expiresAt}, requester proof required. Poll at least 2 seconds apart, maximum 60 per request. No account ID or identity data exposed.
- GET /identity/qr/inspect?request=<reference> -> {requestId,matchingNumber,expiresAt,state,requestDevice}, current native verified enrolled signed trusted device only.
- POST /identity/qr/approve/options {requestId,matchingNumber} -> {options,expiresAt}; fresh WebAuthn get options with exact Cloud RP and userVerification required, bound to scanner session/account/current credential and request. Clear expiry maximum 120 seconds.
- POST /identity/qr/approve/confirm {requestId,matchingNumber,credential:<signed assertion JSON>} -> {ok:true,state:'approved'}, no session/token returned or requester proof.
- POST /identity/qr/deny {requestId,matchingNumber} -> {ok:true,state:'denied'}; only signed trusted native device, and only original approving session can revoke an already approved pending request.
- POST /identity/qr/cancel {} -> {ok:true}, requester proof, requester cookie clear.
- POST /identity/qr/redeem {} -> {ok:true}, actual genuine secure Better Auth signed session cookie + pending cookie clear, no token JSON. Ordinary requester session is not trusted enrollment.
- Error codes QR_UNAVAILABLE 503, QR_REQUESTER_REQUIRED/AUTHENTICATION_REQUIRED 401, TRUSTED_DEVICE_REQUIRED/FORBIDDEN 403, INVALID_REQUEST/INVALID_DEVICE_PROOF 400, QR_NOT_FOUND 404, QR_NOT_APPROVED/QR_EXPIRED/QR_ALREADY_USED/QR_DENIED 409, TRY_LATER 429. Better Auth redeem error object {code,message}; other endpoints {error}. No raw DB/provider/credential errors or secret logs.

## Abuse controls and storage

Dedicated edge throttling before DB/identity lookup; durable global 5000 QR actions/day, 100 starts/day, 30 starts/network/day (IPv4 address / IPv6 /64), 20 approval options/owner/day. Each request max three option generations, five assertion attempts per issued challenge and 60 polls. Bounded expired request/old budget cleanup (100 per later start; no daily refund). Existing same-day network counters at the previous limit of 10 are upgraded atomically in the next accepted start, retaining every prior attempt. Only requester HMAC hash stored, no raw bearer or account/password in QR. Matching number is HMAC-derived from reference and secret, not authentication. All endpoint responses no-store; exact Cloud Origin and CSRF checks for writes, cross-origin read denied. User verification is authenticator gesture/cryptographic proof, not hardware attestation or identity document.

## Validation and rollout

`node scripts/test-qr-signin.mjs`: actual source-only Worker signed auth, random disposable DB, two genuine native verified/trusted accounts, software P-256 WebAuthn registration and UV assertions, opaque reference vs requester proof, exact matching number, no approval by unverified/nontrusted/wrong owner or invalid signature/origin/UV, explicit signed approval, one-use genuine session (not newly trusted), existing OAuth consent callback/state, deny/cancel/expiry/approver revocation and durable quotas. No external provider/production data. CI includes this fixture. Production gate: actual Cloud gateway preserves only correct signed device/requester cookies, real phone scan rendered QR and WebAuthn prompt on enrolled device, requester authenticates only after explicit approval; physical testing and reviewed secret/flag/migration configuration. RP remains pinned to Cloud; new independent-domain migration needs explicit re-enrollment, never relaxed origin.


Existing email-verified legacy members can additionally use explicitly enrolled QR passkeys once [legacy QR enrollment](LEGACY-QR-PASSKEY.md) is reviewed and enabled. This preserves their existing account identities.

Requester may additionally consent to additive trust with optional boolean `trustThisDevice` at redemption (default false); at ten live trusted sessions the signed-in member remains ordinary and no existing trust is removed. See trusted-signin-staged.md.
