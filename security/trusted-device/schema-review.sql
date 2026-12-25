-- DESIGN FIXTURE ONLY: NOT part of worker/migrations and MUST NOT be applied
-- to production until independent security review, issuer verification and rollout.
CREATE TABLE trusted_device (
  device_id TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL,
  credential_id TEXT NOT NULL UNIQUE,
  cose_public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL CHECK(sign_count >= 0),
  backup_eligible INTEGER NOT NULL CHECK(backup_eligible = 0),
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX trusted_device_account_active ON trusted_device(account_id, revoked_at);
CREATE TABLE trusted_device_enrollment (
  enrollment_id_hash BLOB PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL,
  member_session_hash BLOB NOT NULL,
  challenge_hash BLOB NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE INDEX trusted_device_enrollment_expiry ON trusted_device_enrollment(expires_at);
CREATE TABLE trusted_device_attempt (
  attempt_id_hash BLOB PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL,
  pending_browser_session_hash BLOB NOT NULL,
  oauth_request_ref_hash BLOB NOT NULL UNIQUE,
  oauth_client_id TEXT NOT NULL,
  oauth_redirect_hash BLOB NOT NULL,
  oauth_state_hash BLOB NOT NULL,
  oauth_pkce_challenge_hash BLOB NOT NULL,
  oauth_nonce_hash BLOB NOT NULL,
  number_match_hmac BLOB NOT NULL,
  code_attempts INTEGER NOT NULL DEFAULT 0 CHECK(code_attempts BETWEEN 0 AND 5),
  approval_session_hash BLOB,
  approval_device_id TEXT REFERENCES trusted_device(device_id),
  approval_challenge_hash BLOB UNIQUE,
  approval_challenge_expiry INTEGER,
  state TEXT NOT NULL CHECK(state IN ('pending','approved','denied','expired','consumed')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER,
  consumed_at INTEGER,
  CHECK(expires_at > created_at),
  CHECK(state NOT IN ('approved','consumed') OR approval_device_id IS NOT NULL),
  CHECK(state <> 'consumed' OR consumed_at IS NOT NULL)
);
CREATE UNIQUE INDEX trusted_attempt_one_active ON trusted_device_attempt(account_id)
 WHERE state IN ('pending','approved');
CREATE INDEX trusted_attempt_expiry ON trusted_device_attempt(expires_at);
CREATE TABLE trusted_device_recovery_code (
  recovery_id TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL,
  salt BLOB NOT NULL,
  code_hmac BLOB NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  consumed_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX trusted_recovery_account ON trusted_device_recovery_code(account_id, consumed_at, revoked_at);
