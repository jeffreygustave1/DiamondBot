# DIAMOND owner Account settings (staged)

Enable only after reviewing additive migration 0023 and setting dedicated server-only
`DIAMOND_ACCOUNT_SETTINGS_SECRET` (32+ high-entropy bytes) and explicit
`DIAMOND_ACCOUNT_SETTINGS_ENABLED=1`. No browser secret, no paid transport, and no
change to existing identity IDs or member accounts by migration. With flag absent,
settings fail closed (503); existing native identity/verified recovery remain independent.

All routes are fixed `/api/identity/account/...`, no arbitrary owner or URL. Cloud gateway
must check its own origin, forward authority cookies with exact authority origin, cap JSON to
24 KiB, and not log credentials. Worker requires actual full signed Better Auth session with
fresh DB check and live owner/expiry, verifies native identity or actual verified backup email.
Native provisional tokens do not qualify. GET is private/no-store; POST requires exact origin
and JSON; Sec-Fetch-Site when present must be same-origin.

- GET `settings` returns account display name, unchanged Diamond ID, separate native and
  backup verification, own verified backup email if present; up to twenty enrolled live
  trusted devices with pseudonymous HMAC IDs, current flag, safe label, creation/expiry;
  explicit password capability and unavailable phone SMS capability.
- POST `name` accepts only bounded normalized name, updates Better Auth display name;
  account ID, DIAMOND username and OAuth subject untouched.
- POST `devices/revoke` accepts own pseudonymous device ID, requires current live trusted
  device, forbids removing current/last device, atomically revokes target session, cascades
  trusted and push records, revokes its stored OAuth tokens, invalidates outstanding owner
  sign-in/recovery approvals via epoch, preserves the currently trusted session and recovery.
  Browser should explicitly warn that the other device is signed out.
- Link a phone by using DIAMONDCloud existing real native passkey or verified trusted-device
  enrollment (sign in on the phone, install/enable the Cloud app). A phone **number** is not
  linked or verified: there is no authorized working SMS sender in this setup. Fixed phone
  link/unlink endpoints return explicit unavailable and never persist numbers or fake codes.
- POST `password/start` requires current password and existing trust. Native users get
  actual WebAuthn UV options for their registered DIAMOND Cloud credential, no email/SMS.
  Legacy verified backup-email account must already have a trusted session enrolled at
  least 60 seconds earlier. Generates an independent, short-lived (120s) purpose-specific
  challenge; code not included in start response.
- GET `password/inbox` is legacy's authenticated private DIAMOND Security Mail lane:
  only pre-existing enrolled trusted owner session can read, preferably a separate
  prior enrolled device (initiating session excluded when an eligible other device is
  available). First eligible reading session is bound once; code HMAC domain-separates
  password-change vs sign-in, binds challenge ID, owner/session, password-stamp, epoch.
  No raw OTP stored in SQL, no email/SMS. When only one already trusted device exists,
  it can review its own internal inbox; no newly issued session can obtain the proof.
- POST `password/confirm` requires initiating session, current password (checked again),
  distinct new password 12–128 chars, challenge ID and the exact proof field: `assertion`
  for native, `code` for legacy. Up to five attempts per challenge, expiry, one-use
  atomic nonce, current credential hash/epoch/session bound; legacy proof must have been
  retrieved by still-trusted owner session, native verifies RP/origin/cryptographic signature
  and UV with actual registered key/counter. On success use real Better Auth password hashing
  and atomically update its credential account (immutable ID unchanged), advance epoch,
  invalidate active/reset/authorization verification artifacts scoped to owner, revoke all
  stored OAuth access/refresh tokens and other sessions, preserve current trusted session,
  current passkey and remaining offline recovery codes. No plaintext secret in storage or
  logs. Direct Better Auth `change-password` and `set-password` paths disabled; existing
  reviewed recovery route remains available. Self-contained externally cached JWTs can
  remain valid until their configured expiry; do not promise immediate revocation of an
  externally cached assertion.
- Owner/global per-day durable attempt caps, 5 password starts/owner/day, 25 confirmations
  per owner/day, max three live challenges; rate-limited name/device actions, bounded
  stale cleanup. No automatic SMS fees.

## Verification

`node --experimental-sqlite scripts/test-account-settings.mjs` exercises the actual Worker,
real signed Better Auth sessions and a disposable full migration-chain SQLite. Native
registration and assertion use real generated P-256 keys and signed WebAuthn data: UV,
origin, challenge/session binding, five-attempt limit and replay rejection. Legacy flow
uses normal email-verification and trusted enrollment against stub sender only, then
independent internal Security Mail from another existing trusted session. Checks name
persistence/immutable account ID, wrong origin/session/owner, device revoke and push cascade,
direct password endpoint disabled, other session invalidation, real OAuth token and pending
authorization-code rejection post-change, old/new password sign-in, remaining offline recovery,
and unavailable SMS. CI runs these tests. No production endpoints, keys, accounts or deliveries
used. See Cloud UI integration tests separately; production enable only after reviewed secret,
migration, deployment and browser proof flow validation.
