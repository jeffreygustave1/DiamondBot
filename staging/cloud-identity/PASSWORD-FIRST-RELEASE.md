# Password-first DIAMONDCloud Identity release (detached)

The owner selected interim password sign-in first, with trusted-device prompts
later. The new candidate code is still disabled by default. Old Bot remains
the existing issuer for its original client IDs. New Cloud origin can be
interim https://diamondcloud.pages.dev; it remains a Cloudflare-hosted service,
not physical infrastructure independence.

## One-use dark provisioning

After operator verifies same account Workers Free, remaining request and D1
read/write/storage capacity, zero incremental costs, and explicit scoped
approval, populate a private mode-0600 reviewed-plan JSON from verified
dashboard evidence; sample intentionally invalid. Record exact reviewed
revision, time, action and account ID. No token or credential in JSON or chat.
Authorized operator injects account-scoped Cloudflare token via vault into
CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID in local environment.

From clean reviewed branch after installing pinned dependencies:
node staging/cloud-identity/provision-disabled.mjs --provision-disabled /private/verified-plan.json /private/new-operation-dir

Script refuses missing/stale plan proof, non-Free plan, insufficient quota,
wrong account, dirty source, existing names, occupied free DB capacity, and
operation-directory reuse. It creates at most one **empty** D1 database and
one Worker with private subdomain/preview disabled, no routes, DB binding,
new random secret piped directly to provider vault (not printed or stored),
and no release-enable flags. It verifies binding/subdomain metadata. It never
mounts Pages routes, applies migrations, creates accounts, reaches private
services, changes billing, or touches old issuer. If any call has uncertain
outcome, stop and inspect protected receipt; no automatic retry or deletion.
The plan-file record is operator evidence, not independent billing API proof.
Do not run if dashboard/plan verification is missing.

## Scoped real account transfer (requires separate explicit approval)

The existing Bot user directory may contain credentials and external OAuth
tokens. Do NOT copy complete database or reuse signing keys, auth secret,
sessions, consent, authorization codes, refresh/access tokens, or external
provider account tokens across issuers.

Before real transfer: obtain separate scoped user approval for password-backed
accounts only (existing immutable user IDs, username, display username,
recovery email and verification status, minimum required profile metadata,
password hash and credential account identifiers/timestamps). Exclude users
without a reviewed transferable credential; provide recovery path, never
silently auto-link by email or username. Exact read access from old DB and
write access to separately verified destination only, bounded row counts and
approved quota/short migration window. Source read-only; both issuer writers
must not concurrently mutate the same migrated identity. Preserve source
and an encrypted protected backup independent of Git. Operator performs
export in authorized private environment, records aggregate counts/manifest
only, authenticated encryption with protected separate key, no plaintext
file in Git/chat/CI artifacts or logs. Restore into empty isolated DB with
fresh Cloud secret, fresh issuer signing keys and reauth. Confirm unique
username/email/file integrity and same immutable account ID; explicit
(issuer,sub) mapping at each relying-party BFF. No old token acceptance by
new issuer. Existing source accounts remain authoritative until cutover.

Synthetic AES-GCM fixture-transfer tests prove the minimum credential
field snapshot, authentic decryption and password verification without
legacy external account tokens, sessions or signing keys. That is not a
real data-transfer authorization or implementation. Stop if actual counts,
provider credentials, hash format or mapping differ from review.

## Actual release candidate gates

Fresh isolated schema: reviewed identity tables and pending continuation
migration in this directory only; no legacy 0014 production client registry.
Register exactly one new Cloud client with the exact approved product callback,
public PKCE S256, openid/profile, consent. Use actual dedicated Cloud UI,
private service binding and exact origin/issuer, old Bot still available.
New worker flags are absent by default. Only after independently verified
account restoration, distinct client registry and one-client release approval:
CLOUD_IDENTITY_RELEASE_MODE=reviewed-password-only-v1
CLOUD_IDENTITY_DATABASE_VERIFIED=isolated-restored
CLOUD_IDENTITY_ACCOUNT_MAP_VERIFIED=reviewed
CLOUD_IDENTITY_CLIENT_REGISTRY_JSON=<one new public client ID to exact callback>
These are operator-controlled receipts, never browser assertions. Validate
actual deployment metadata and database contents independently before use.
No trusted-phone claim or code display; add that feature later with separate
review. Exact host and known callback only, no old client IDs. Both legacy
and new issuer verification must be issuer-specific and cryptographically
validated. Keep existing provider running. Rollback is per-client routing
flag/issuer mapping to old intact account service; no destructive migration.
