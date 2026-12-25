# DIAMOND trusted sign-in (staged, not live)

This introduces an explicit opt-in account policy, rather than changing all accounts at migration time. The independent security inbox is not a mail transport and creates no ordinary email message, address, sender or SMTP dependency. The existing external backup-email OTP is used for first verification and separately for enrollment of an existing verified phone/browser session; ordinary returning sign-in codes stay internal. Codes are derived from a dedicated secret and random challenge IDs; neither internal code plaintext nor the browser pending token is stored in the database. No code is included in push notifications; optional generic encrypted push transport is integrated, off by default.

Requires reviewed migration 0018 (0017 is reserved for password recovery) and a distinct random 32+ character `DIAMOND_TRUSTED_SIGNIN_SECRET`; set `DIAMOND_TRUSTED_SIGNIN_ENABLED=1` only in a disposable environment until the complete recovery/device UX and notification transport are reviewed. A dedicated Cloudflare Rate Limiting binding named `DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER` is mandatory before any staged identity handler reaches D1; the capability endpoint returns 503 rather than a false disabled state if prerequisites are missing. A member must explicitly opt in; a fresh verified session must receive and complete a distinct backup-email enrollment proof. Enrollment binds the current session only, revokes other non-trusted old sessions, and activates account policy. A logged-in but non-enrolled session cannot read incoming sign-in codes. New unverified registrations can only bootstrap verification; OAuth provider-level signup enforcement and explicit OAuth authorize/consent/continue gates stop an unverified session obtaining a new grant. Previous OAuth tokens already issued before opt-in are not retroactively revoked by this staged migration.

Endpoints (all same-origin DIAMONDCloud identity facade; underlying worker prefix /api):
- GET /identity/sign-in-capability -> {trustedSignInEnabled:true|false}, 503 when enabled but prerequisites missing.
- GET /identity/trusted-device -> {eligible,pending,enrolled,signInPending,push:{enabled,enrolled,vapidPublicKey}}; push disabled unless configured and current session enrolled.
- POST /identity/trusted-device/enroll/request {} -> {ok,expiresAt}; independent OTP proof only to existing verified backup email.
- POST /identity/trusted-device/enroll/confirm {code} -> {ok,enrolled}; exact existing session only.
- POST /identity/sign-in/start {identifier,password} -> {challengeRequired:true,expiresAt} and Secure HttpOnly host-only pending cookie. No authenticated session or token or OAuth redirect. STANDARD_SIGN_IN_REQUIRED is only returned after actual credential verification for accounts without opt-in policy. The legacy standard endpoints remain usable for these non-enrolled accounts.
- GET /identity/sign-in-requests -> {requests:[{id,code,createdAt,expiresAt}]} only for a freshly resolved, currently verified enrolled session of the corresponding account.
- POST /identity/sign-in/confirm {code} -> {ok:true}, atomically consumes the matching pending challenge and creates actual Better Auth session cookie, no bearer returned. Continue original signed OAuth request after success from the frontend. Expiry five minutes, five incorrect attempts per pending challenge, rate limits on identifiers/accounts and global requests. Same-site cross-origin code listing denied.
- POST /identity/trusted-device/recovery/start {identifier,password} -> {accepted:true,expiresAt} and separate Secure HttpOnly host-only recovery cookie. Existing verified backup recipient only; ordinary inaccessible Diamond address never used.
- POST /identity/trusted-device/recovery/confirm {code} -> {recoveryApproved:true,expiresAt}. No authenticated session, cookie or OAuth grant. Approved step expires within two minutes.
- POST /identity/trusted-device/recovery/complete {} -> {ok:true,enrolled:true}. Explicit action consumes proof, creates genuine session, and atomically revokes all other sessions and pending grants while binding replacement trusted session. Policy epoch increments to block concurrent stale grants. Both starts recognize cosmetic `name@diamond.com` as DIAMOND username, not an email.
- POST /identity/device-subscribe accepts raw browser PushSubscription JSON {endpoint,expirationTime,keys:{p256dh,auth}} from a trusted verified current session and exact origin. Returns {ok:true,enrolled:true}; disabled or missing keys fails closed. POST /identity/device-unsubscribe {} removes that session's own subscription even if push transport is disabled, while trusted sign-in remains active. The browser must also unsubscribe locally.

Database trigger requires a short-lived one-time exact session-token grant for enrolled accounts independent of hook race, including if the feature flag is accidentally disabled. **Do not enable for live members before reviewed recovery and physical-device UX**. If all trusted sessions expire, returning login correctly fails with TRUSTED_DEVICE_RECOVERY_REQUIRED; the separate recovery procedure requires password proof and independent backup-email proof before explicit replacement. Do not disable after opt-in without a safe rollback; flag alone does not bypass the database trigger. Newly approved password+code sessions are not automatically trusted devices. Active ordinary mailbox and external mail prerequisites remain separate. Device trust is session-based, not hardware-attested: physical phone notifications, durable enrollment/revocation and recovery, policy migration, prior third-party session handling and cross-site production OAuth testing must be reviewed before broad activation.

Private reproducible actual worker integration test: `node scripts/test-trusted-signin.mjs` with installed repository dependencies (Node native SQLite available). The fixture copies only source, substitutes the existing OMEN native SQLite adapter, creates a random temporary SQLite, applies all migrations, captures provider acceptance exclusively for synthetic example.invalid recipients and a synthetic official-format PushSubscription; verifies independent AES-GCM decryption of the exact generic prompt and old subscription revocation, and exercises actual Better Auth, actual signup and OTP verification, independent trusted-device enrollment, real OAuth consent/callback, password-first pending cookie and same-account trusted inbox, wrong codes, replay, direct auth bypass, revoked sessions, direct SQL trigger guard, and expiry fail-closed. It never connects to a production database or provider. Local Wrangler/D1 migration application is verified separately; production D1 Worker deployment and physical phone notification remain unverified. All registration verification, device enrollment and device recovery deliveries reserve from the existing shared identity_email_budget <200/day, on top of additional per-purpose limits. The password-reset branch must continue sharing this same budget.

### Additive trusted devices (current release)
Returning accounts with an existing trusted-device policy receive their usual
six-digit sign-in code only inside DIAMONDCloud Mail on a preexisting trusted
session. A fresh pending requester has no session and cannot read that code.
The same code is visible from each existing independently trusted device.
Initial legacy enrollment uses the previously verified backup contact only
when no policy exists. The separate explicit lost-device recovery retains its
password + backup proof and intentional revocation semantics.

Both Mail confirmation and QR requester redemption accept an optional boolean
`trustThisDevice` (default false). After the one-use code or fresh passkey
approved QR proof creates a genuine signed session, selecting trust adds only
that session, subject to a ten-live-device owner cap, exact live session and
current policy epoch. No existing trust is deleted. Without selection,
responses remain `{ok:true}`. When selected, return `{ok:true,enrolled:true}`
or at the cap `{ok:true,enrolled:false,trustLimitReached:true}`: ordinary
authentication succeeds and the member can explicitly manage devices.
The existing native return passkey path uses actual password + UV proof and
enrolls additively; migration 0029 caps that trigger too without deleting old
devices. Cap does not change explicit recovery/revocation or password-change
security procedures. Expired sessions do not count. A signed but untrusted
session cannot use initial backup enrollment after policy creation.

Capability routes advertise `additiveTrustEnabled:true` alongside enabled
returning/QR capability. The trusted device status includes
`hasTrustedDevices` and authoritative `enrollmentMethod` (`first-email`,
`existing-trusted`, `passkey`). Security Mail sign-in-request response includes
serverTime in epoch milliseconds for clock-independent display. Not a
replacement for server-enforced expiry.

### Optional backup-email sign-in (separate from lost-device recovery)
Enable only after migration `0030_identity_backup_signin.sql`, existing trusted
sign-in and existing verified Brevo sender are active, via
`DIAMOND_BACKUP_SIGNIN_ENABLED=1`. Sign-in capability advertises
`backupSignInEnabled:true` only with available configuration. No new key or
provider required.

POST `/api/identity/sign-in/backup/start` accepts exactly
`{identifier,password}`; the member explicitly chooses this alternative.
Credential validation uses existing account and identifier limits. Only a
previously externally verified primary address or explicitly verified current
linked alias is eligible; no client recipient/address field, no placeholder,
no account existence or destination disclosed to bad credentials. For a valid
credential, legacy uses its primary address unless a verified alias was the
identifier; native uses its linked verified alias, if configured. This is not
external email verification, password reset, first enrollment or recovery.

The separate purpose-specific email code expires in five minutes and is bound
to a server-issued pending **Secure HttpOnly host-only** cookie and exact
account, contact type, current linked hash, password stamp and policy epoch.
Store only a code HMAC and requester cookie HMAC. Shared 200/day identity
sender budget, additional 100/day global backup delivery cap, 3/day/account,
60-second account spacing, five guesses, and existing edge throttles apply.
No refund for provider failure. POST `/api/identity/sign-in/backup/confirm`
accepts exactly `{code}`; atomically consumes the current challenge, rechecks
the contact/password/epoch, and issues a regular authenticated session.
This never confers trusted-device status, changes emailVerified, sends
internal mail, removes sessions or revokes devices. Trusted devices remain
available; normal returning sign-in still prefers DIAMOND Mail and QR remains
unchanged. Lost-device recovery remains an explicit destructive recovery path.
