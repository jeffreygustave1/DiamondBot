-- Optional QR passkey for an existing verified legacy account.
-- Does not change primary email, emailVerified, native-account claims or policy.
CREATE TABLE identity_legacy_qr_passkey (
 user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
 credential_id TEXT NOT NULL UNIQUE, credential_key TEXT NOT NULL,
 credential_counter INTEGER NOT NULL, policy_epoch INTEGER NOT NULL,
 enrolled_ms INTEGER NOT NULL
);
CREATE TABLE identity_legacy_qr_enrollment (
 session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 email TEXT NOT NULL, policy_epoch INTEGER NOT NULL, password_stamp TEXT NOT NULL,
 request_id TEXT NOT NULL UNIQUE, code_hash TEXT NOT NULL,
 created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('reserved','sent','proved','registered','consumed','failed')),
 attempts INTEGER NOT NULL DEFAULT 0, challenge TEXT, challenge_kind TEXT,
 challenge_expires_ms INTEGER, option_count INTEGER NOT NULL DEFAULT 0,
 credential_id TEXT, credential_key TEXT, credential_counter INTEGER, consumed_nonce TEXT
);
CREATE INDEX identity_legacy_qr_enrollment_owner ON identity_legacy_qr_enrollment(user_id,expires_ms);
CREATE TABLE identity_legacy_qr_email_budget (
 scope TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL, ceiling INTEGER NOT NULL,
 PRIMARY KEY(scope,day), CONSTRAINT legacy_qr_daily_budget CHECK(count BETWEEN 0 AND ceiling AND ceiling BETWEEN 1 AND 50)
);
CREATE INDEX identity_legacy_qr_email_day ON identity_legacy_qr_email_budget(day);
-- A credential ID cannot be shared between native and legacy account types.
CREATE TRIGGER identity_legacy_qr_unique_native_insert BEFORE INSERT ON identity_legacy_qr_passkey
WHEN EXISTS(SELECT 1 FROM identity_native_account WHERE credential_id=NEW.credential_id)
BEGIN SELECT RAISE(ABORT,'credential already enrolled'); END;
CREATE TRIGGER identity_legacy_qr_unique_native_update BEFORE UPDATE OF credential_id ON identity_legacy_qr_passkey
WHEN EXISTS(SELECT 1 FROM identity_native_account WHERE credential_id=NEW.credential_id)
BEGIN SELECT RAISE(ABORT,'credential already enrolled'); END;
CREATE TRIGGER identity_native_unique_legacy_insert BEFORE INSERT ON identity_native_account
WHEN EXISTS(SELECT 1 FROM identity_legacy_qr_passkey WHERE credential_id=NEW.credential_id)
BEGIN SELECT RAISE(ABORT,'credential already enrolled'); END;
CREATE TRIGGER identity_native_unique_legacy_update BEFORE UPDATE OF credential_id ON identity_native_account
WHEN EXISTS(SELECT 1 FROM identity_legacy_qr_passkey WHERE credential_id=NEW.credential_id)
BEGIN SELECT RAISE(ABORT,'credential already enrolled'); END;

