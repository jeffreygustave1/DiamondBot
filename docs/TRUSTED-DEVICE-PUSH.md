# DIAMOND Cloud trusted-device Web Push (staged transport)

This is optional delivery, not authentication. A successfully authenticated returning-sign-in
password stage must already have persisted a bounded pending challenge. The transport sends
only the constant generic text **DIAMOND sign-in request. Open Cloud to review**. The OTP
is never sent to any notification service, shown on a lock screen, or stored by this module.
Verified trusted devices open Cloud and authenticate to retrieve the code from the identity
service. Notification permission, trusted-device enrollment and browser support are independent.

## Server integration contract

- Apply additive `0019_identity_trusted_push.sql` ONLY after reviewed trusted-sign-in migration
  0018. Session/trusted-session deletion cascades to subscription deletion. Do not apply it
  against unverified production infrastructure.
- Initialize server-only `createTrustedSigninPush({db, enabled, vapidPrivateJwk, vapidSubject})`
  from explicitly configured Worker environment. Private Worker secrets `DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK` and `DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT`, plus explicit `DIAMOND_TRUSTED_PUSH_ENABLED=1`, are required. Defaults remain disabled. Trusted sign-in itself must also be enabled and separately provisioned. `enabled` must be boolean `true` (not a
  truthy string), and a valid matching P-256 private JWK (kty, crv, x, y, d) and contact URI
  (e.g. the official Cloud HTTPS site or mailto contact) must be present. Never put a private
  JWK in browser JS, logs, a repo, or a dashboard response. Return only the public key.
- Call `status({userId, sessionId})` only with IDs derived from a verified authenticated
  session. Returns `{enabled,enrolled,vapidPublicKey}` for that session; enabled means
  the owner is eligible and the transport is configured. It does NOT imply push permission
  or a live endpoint until browser subscription succeeds.
- Same-origin, authenticated and explicitly opted-in POST enrollment:
  `subscribe({userId,sessionId,subscription})`; subscription is standard PushSubscription
  JSON, endpoint + optional expirationTime + keys.p256dh + keys.auth. It returns
  `{ok,enrolled}`, **not** endpoint or auth material. Server must enforce request-size
  cap and exact origin/CSRF, derive IDs from verified session, not submitted IDs.
  Require status/enrollment path to be installed Cloud user gesture on supported clients.
- Same-origin, authenticated POST opt-out: `unsubscribe({userId,sessionId})`, returns
  `{ok,enrolled:false}`. Transport disabled does not block authenticated opt-out. Browser
  should also unsubscribe locally. Password/security recovery and device revocation must
  delete the trusted session; session FK cascade then removes subscription.
- For the new pending login stage, after password verification and successful pending challenge
  database INSERT, trigger `notify({userId,challengeId})` via execution context waitUntil where available.
  Never accept owner identity or arbitrary payload from a public route. The only result is
  aggregate `{accepted,attempted}`. Never use this result to approve an authentication request.
  If notification is unavailable, the trusted installed Cloud app can still open and retrieve
  its pending request after authenticating; browser recovery is independent.
- Run bounded private `prune()` periodic job to remove expired subscriptions and dispatch
  reservations more than eight days old. Keep budgets unrefundable across account/sign-out
  changes during a current day. DB stored endpoints and auth secrets are private transport
  credentials; prevent database export through general member APIs. They are never exposed
  by the status or subscription methods.

## Transport and limits

RFC 8291 encrypts single-record aes128gcm with ephemeral P-256 ECDH, subscriber public key,
auth secret, random salt, HKDF/HMAC-SHA256 and AES-GCM. RFC 8292 VAPID signs ES256 JWT with
endpoint origin as audience, 300-second expiry, contact subject, independent signing key.
Authentication header discloses only the VAPID public key and service JWT. Network requests
are only to canonical provider HTTPS PushSubscription endpoints (Apple's documented
`*.push.apple.com`, FCM `/fcm/send/<token>`, Mozilla updates push `/wpush/v[123]/<token>`).
Reject IPs, arbitrary domains, explicit ports, userinfo, encodings/query fragments and redirects.
TLS uses the Worker standard fetch runtime. Fetch uses redirect: manual (supported by the
2026-08-04 compatibility date), rejects every 3xx, and never follows or reads Location. Extend allowlist deliberately only after official
provider documentation and tests; no DNS-resolved custom hosts. 60s TTL, one topic, no retries,
5s deadline per delivery, at most three live subscriptions per owner. A challenge dispatch is
reserved once, at most five/account/day (60s cooldown) and 100 globally/day, bounded to three
provider calls for each dispatch. 404/410 conditionally remove the same stale row; exceptions
and other responses are sanitized. No provider body or endpoint is logged. No real keys or
provider accounts needed to execute synthetic tests.

## Verification

`node --test scripts/test-identity-trusted-push.mjs` runs real Web Crypto encryption/signing,
independently verifies ES256 with Node Crypto, decrypts with independent Node HKDF and
AES-GCM, and exercises the exact subscription/dispatch SQL using SQLite. It tests provider
allowlist, cross-account/revoked/expired/unverified sessions, durable quota, duplicate dispatch,
generic plaintext, status, cleanup and no retries on errors.

Combined signed Worker fixture `node scripts/test-trusted-signin.mjs` exercises real local accounts and OTP verification, trusted enrollment, actual password-stage pending challenge, generic encrypted mock-provider notification (independently decrypted), successful six-digit confirmation and OAuth, lost-device recovery, session/subscription revocation and explicit unsubscribe. All 19 migrations applied to disposable local D1; build and Wrangler dry-run passed.

Before enabling: reviewed account integration tests, explicit VAPID key provisioning via Worker
secrets, supported browser installation/permission, actual consenting Apple/Android/desktop
devices, authenticated notification click, sign-out/rotation/revocation, application-side service
worker and tested fallback. No real provider delivery or production deployment performed.

Primary references:
- https://www.rfc-editor.org/rfc/rfc8291.html
- https://www.rfc-editor.org/rfc/rfc8292.html
- https://www.rfc-editor.org/rfc/rfc8030.html
- https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers
- https://developer.chrome.com/blog/web-push-interop-wins
- https://blog.mozilla.org/services/2016/08/23/sending-vapid-identified-webpush-notifications-via-mozillas-push-service/
