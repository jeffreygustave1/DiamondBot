# Optional verified DIAMOND sign-in email alias (staged)

Native DIAMOND accounts can keep their own DIAMOND ID, device-authenticated account
and internal identity placeholder. An external email is optional. Adding one does
**not** change the Better Auth `user.email`, `emailVerified`, username, user ID,
OIDC subject/claims, trusted sessions or account recovery policy. Legacy primary
email remains unchanged. One verified optional alias can be linked, replaced, or
unlinked by its verified owner.

## Deployment gate

Review additive migration 0025 after 0023 account settings and 0024 onboarding.
Provision a stable, dedicated server-only `DIAMOND_EMAIL_ALIAS_SECRET` (32+ bytes
of cryptographic randomness) and opt in via `DIAMOND_EMAIL_ALIAS_ENABLED=1`.
The feature is disabled by default. For linking, the existing
`DIAMOND_EMAIL_VERIFICATION_ENABLED=1`, verified Brevo sender credentials and free
delivery capacity must actually be available. Status distinguishes configured
email delivery from linked state. Unlinking an existing alias never requires
external mail delivery. If the alias feature is disabled or its secret missing,
status returns 503 instead of falsely indicating an empty account. ID sign-in
remains available; keep verified alias lookup secret stable until a reviewed
key-rotation migration.

- Private normalized external contact is stored in protected D1 like Better Auth
  primary email, with a domain-separated HMAC-SHA256 unique lookup hash. Neither
  contact nor hashed identifier is returned in public/OIDC endpoints, nor logged.
  Owner UI sees only first local-part character + `***@domain`. Pending contact
  lives in the private challenge row temporarily and is cleared on consumption,
  failure or revocation; bounded expiry cleanup. This design intentionally uses
  a private normalized column as a database-level collision key, not a claim of
  encrypted-at-rest contact storage.
- Indexed normalized-primary lookup + unique alias columns + SQL triggers protect
  both directions atomically: alias cannot claim any existing primary email, and
  any future Better Auth signup/update cannot take a verified alias (all
  case-insensitive normalized). No account merging or takeover. Exact old alias
  snapshot and policy epoch prevent concurrent replacement/unlink of one slot.
- Trusted sign-in start can resolve a verified email alias to immutable account ID
  after looking for an actual primary email. Native passkey return and native
  offline recovery credential lookup also accept a verified alias. Same DIAMOND
  password and normal trusted-device Security Mail/UV passkey proof remain
  required; no automatic email OTP at every login. Native offline recovery still
  requires its actual one-time offline code and new passkey. Alias never changes
  legacy primary email, routes to third-party OAuth, or grants email password
  recovery; external recovery request continues to look up primary verified
  addresses only. Direct password-only native login stays blocked.

## Owner API contract

Fixed routes under `/api/identity/account/email`, authenticated real full verified
Better Auth session (fresh DB check), no arbitrary owner or query. Native scoped
bootstrap cookie is not a full account; native verified device identity is distinct
from legacy verified primary/backup email. POST exact authority origin and JSON,
same-origin browser fetch if header present; Cloud gateway verifies its own incoming
origin and request limits before forwarding authority cookie/origin. 24 KiB cap,
private no-store responses. Never log passwords, codes or raw chosen address.

- GET base: `{linked,maskedAddress?,verificationAvailable,proof}`, proof is
  `passkey`, `security-mail`, or `trust-required`.
- POST `/start`: `{action:"link",email,currentPassword}` or
  `{action:"unlink",currentPassword}` -> `{proof,challengeId,expiresAt,options?}`.
  Validate ASCII normalized external address, reject DIAMOND internal/reserved
  domains and collisions. Real current password required. Native returns actual
  WebAuthn options with UV required on Cloud origin/RP; legacy requires enrolled
  trusted session preexisting ≥60s.
- GET `/inbox`: `{messages:[{challengeId,code,expiresAt,purpose:"email-alias"}]}`
  only preexisting enrolled legacy trusted owner session; first viewing session
  bound, other prior trusted session preferred if available. Internal
  six-digit proof is domain-separated from login/password-change and external
  email code. Native uses actual UV passkey instead.
- POST `/prove`: `{challengeId,currentPassword,assertion}` for native or
  `{challengeId,currentPassword,code}` for legacy. Verify current password, real
  WebAuthn signature/origin/RP/UV/counter or prior trusted internal code; bind
  session, previous alias, password hash stamp, epoch and exact challenge.
  Unlink atomically returns `{ok:true,linked:false}` and retains current
  device/passkey and primary/offline recovery. For link, reserve from existing
  global daily email budget (200 shared sends) before sending actual Brevo
  six-digit email verification through manual non-following redirect policy.
  Provider must return 201 and messageId, or report explicit failure (no fake
  success). Return `{ok:true,verificationRequired:true,expiresAt,maskedAddress}`.
- POST `/confirm`: `{challengeId,code}`. Exact initiating owner/session with
  previously completed step-up, same policy epoch and password hash, email code
  hashed purpose-specifically, max five attempts, 5-minute expiry. Atomically
  consume nonce and insert/replace only owner's alias. Return
  `{ok:true,linked:true,maskedAddress}`. Successful link/unlink advances policy
  epoch and clears stale login/offline recovery stages/grants; existing trusted
  members and actual recovery codes retained.
- 5 starts/owner/day, 25 proof/confirmation attempts/owner/day, five attempts per
  specific proof stage, bounded global rate/spacing and three live challenges per
  account; no arbitrary API recipient or external send before strong step-up.
  Status may show delivery configured while shared remaining daily budget
  later returns 429. No OTP displayed to a lock screen or generated by browser.

## Verification

`node --experimental-sqlite scripts/test-email-alias.mjs` builds actual Worker,
uses real Better Auth signed native/legacy sessions, real P-256 WebAuthn
registration/UV signatures, preexisting trusted internal proof, and a synthetic
intercept of actual Brevo request/201. Tests native emailVerified=false and
unchanged immutable subject/placeholder, primary collision and replay, unverified
alias not accepted, normal trusted Mail and native returning sign-in, native
password+offline code lookup (no full session), no alias-based password recovery
email, cross-owner forged code, unlink and stale pending invalidation;
concurrent verified contacts racing each other, actual primary signup racing
verified alias confirmation, and replacement racing unlink all preserve one-slot
and collision guarantees. Test uses disposable full migration-chain SQLite and
no real accounts/mail. CI also runs native, trusted and account-settings regressions.
