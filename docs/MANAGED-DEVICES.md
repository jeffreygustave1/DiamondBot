# Managed DIAMOND issuer devices

This is a **session** registry, not a physical operating-system device manager.
The independent owner-authenticated Cloud Settings API lists genuine current
(nonexpired) Better Auth sessions, including ordinary and trusted sign-ins.
No token, IP address, exact user agent, or raw session identifier is returned.
The classification is coarse and derived from the session's user agent; it
can be inaccurate. Every list returns up to 25 records with authenticated
owner-bound opaque cursor and opaque encrypted device handles. Handles are
randomized each list; they are not bearer authentication and a different
account cannot decrypt them.

## Contract

- GET /api/identity/account/devices[?cursor=...] → `{devices:[{id,label,current,trusted,locked,createdAt,expiresAt}],nextCursor,managementAvailable,lockAvailable}`. Dates ISO; nextCursor null or opaque base64url. A locked historically trusted session is still marked trusted and locked, but cannot act as a trusted device until unlocked.
- POST /api/identity/account/devices/{remove|lock|unlock} exactly `{deviceId,currentPassword}` → `{ok:true}`. Password is transient, never saved. Current signed verified owner session must already be trusted at least 60s, active, unlocked, and different from target. Current/last trusted session cannot be locked or removed. Rate: 10/day/owner, 1000/day global and per-owner 5s spacing (failed attempts reserve their slot), in addition to the existing Account Settings edge binding. Reauth failures do not disclose another owner's sessions.
- Device errors: `SIGN_IN_REQUIRED`, `INVALID_DEVICE`, `KEEP_CURRENT_DEVICE`, `DEVICE_UNAVAILABLE`, `TRUSTED_DEVICE_REQUIRED`, `INVALID_CREDENTIAL`, `TRY_LATER`, `DEVICES_UNAVAILABLE`.
- GET /api/auth/get-session on a recognized still-locked retained cookie returns HTTP 423 `DEVICE_LOCKED`; no session or private content. Other protected routes deny as unauthenticated. Unlocked session may resume the original retained cookie before original expiry; if client already discarded cookie or it expired, sign in again. No forced OS lock or tracking.

## Enforcement and scope

Migration 0031 adds stored encrypted token lock records and a locked-excluding
trust-authority view. Dedicated 256-bit hex secret `DIAMOND_MANAGED_DEVICE_SECRET`
derives purpose-separated AES-GCM/HMAC keys. Lock atomically seals the actual
server-side token with owner/session AAD and rotates it to a random unissued
placeholder, so the prior signed cookie cannot resolve at any Better Auth
endpoint. Signed cookie session cache is disabled, even across feature flag
rollback. Trusted Mail, QR approval, notifications, and step-up routes query
the active-unlocked trust view. At lock or remove, the session's issued OAuth
access and refresh tokens are revoked, authorization codes removed, pending
QR approvals and session-bound security step-up proofs cancelled, push
subscription removed; current outstanding account-wide Mail login codes are
cancelled because an existing locked device might have viewed any code.
No other user's session or another signed/trusted device is removed. Existing
native/legacy credentials, account subjects, passwords, and other session
trust remain unchanged; no shared policy epoch advance. DB triggers reject
new OAuth token/code issuance on a locked session even during race.
Unlock from another eligible trusted device restores only the sealed token;
old revoked OAuth tokens and proofs are intentionally not resurrected.
Remove deletes exactly the chosen signed session; locked session removal also
cascades its sealed token. Ordinary session lock does not turn it trusted.
Expired sessions are not listed and cannot be unlocked or restored.

Generic Better Auth raw session-list/revoke endpoints are disabled; Cloud
Settings uses the above privacy-safe scoped operations. Sign out still works.

Important: an already-issued self-contained signed ID token or a separate
product's independent cached/Firebase/local application session is not
instantly revoked by this issuer alone. Product integrations need a live
session-aware check for immediate cascading lock beyond DIAMOND Cloud/Identity
and issuer OAuth access/refresh authorization. This is not a global device or
OS lock; a device with correct password plus independent approved MFA may
create a new legitimate session. Do not claim an instant lock across all
unrelated cached app sessions.

## Rollout

Apply migration 0031 before releasing the Worker code because trust-query
view enforcement and OAuth issuance triggers are not optional. Securely
install the dedicated managed-device secret (keep stable for unlock); then set
`DIAMOND_MANAGED_DEVICES_ENABLED=1` only after Cloud gateway and UI are verified.
Flag off prevents additional mutation, but previously locked tokens remain
invalid; preserve key and reviewed unlock workflow. No production data is
changed by migration. Existing verified account settings edge binding is
required, no new provider or resource.

Tests use genuine signed synthetic sessions and no live account, email or
provider. OAuth issue/revoke, password authorization, session isolation,
locked Mail/QR and expiry/one-use behavior are tested through Worker routes.
