# Forgot DIAMOND ID — verified-contact reminder (staged)

DIAMOND ID reminder is independent of password recovery. It can email the existing
cosmetic sign-in identifier `username@Diamond.com` to a previously verified external
primary email or optional verified alias. It never creates a password reset token,
changes credentials, grants a session, verifies a device, emails internal
`@Diamond.com`, or exposes ID or account existence on a public endpoint.

## Owner contact and delivery safety

A real DIAMOND ID must already exist and have a password-backed account. For
primary email, query the case-normalized indexed primary column and require
`emailVerified=1`; delivery uses the exact stored verified contact (not a
caller-supplied variation). For optional external contact, use existing dedicated
verified alias HMAC lookup, require matching private normalized contact, immutable
owner and current verified account (native credential or legacy verified primary).
Native identity placeholder and `emailVerified` are not changed. Alias recovery
only sends the ID reminder; the existing password recovery path is untouched.

Contact resolution runs in a queued task after a uniform public acknowledgment.
User, exact contact, current username, verified state and password-backed account
must match both atomic provider reservation and a final immediate recheck; if
alias was removed, primary changed or ID unavailable, no delivery. No arbitrary
recipient forwarding, alternate destination, or recovery link. Only an actual
Brevo sender with 201 + message ID counts as successful; redirects manually
rejected, no provider response/recipient/ID logged. There is no delivery status
or account existence in the public response.

Dedicated keyed attempt tables contain only domain-separated HMAC contact/network/
owner keys (existing stable OTP secret), counts, timestamps, random operation IDs.
Durable global 1000 request attempts/day, 10/network/minute, 3/contact/day, 2
eligible delivery reservations/account/day across primary+alias. IPv6 aggregated
by /64. Existing recovery edge binding checked globally and per network before DB
reads, atomic shared email budget maximum 200/day with other identity email
features; no refund after delivery failure. Bounded counter cleanup. Provider
work is not awaited in public response. No paid service provision or new secret.

## API

- GET `/api/identity/recovery/id/capability` -> `{idRecoveryEnabled:boolean}`.
  This describes available configured route, not a guarantee of remaining budget.
- POST `/api/identity/recovery/id/request` exact authority Origin and JSON
  `{email}` only (≤1024-byte request). Verified external contact only. All unknown,
  invalid/reserved (including @Diamond.com), unverified, removed, missing-ID,
  rate-limited and eligible requests return the same HTTP 202:
  `{"ok":true,"message":"If this email is a verified DIAMOND contact, your DIAMOND ID will be sent to it."}`.
  Malformed body 400, cross-origin 403, disabled/missing infrastructure 503.
  Cloud gateway must require its own incoming Origin, forward the authority Origin
  and actual visitor IP through established verified proxy, and never log the email.
  No signed-in session or native bootstrap required to request reminder, no session
  is issued. Signed-in members can also view their existing ID in private Settings.
- A native member without previously verified optional external alias must use the
  DIAMOND ID already recorded or their signed-in trusted Cloud profile; no
  invented email-based recovery or third-party disclosure.

## Gate and verification

Additive migration 0028 after reviewed prior identity migrations. Explicit
`DIAMOND_ID_RECOVERY_ENABLED=1`, existing verified Brevo sender/credentials and
`DIAMOND_EMAIL_VERIFICATION_ENABLED=1`, stable existing `DIAMOND_OTP_SECRET`≥32
bytes, recovery limiter binding and execution waitUntil. Verified alias flag/key
required for optional alias resolution. Workflow opt-in is `id_recovery=ID-RECOVERY`
only after reviewed migration and verified free delivery capacity. No actual
activation in this change.

`node --experimental-sqlite scripts/test-id-recovery.mjs` exercises actual
Worker and real signed Better Auth native V2/legacy accounts, genuine native
passkey signatures and existing alias step-up, synthetic intercept of Brevo delivery,
unknown/unverified/unlinked/internal addresses, primary and alias exact recipient,
generic response while provider held, alias unlink race before reservation,
shared budget, owner caps across contacts, provider failure and no password reset
via alias. Disposable SQLite full migrations only; no actual provider network or
member data. CI runs this fixture.
