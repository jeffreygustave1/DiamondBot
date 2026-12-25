-- Additive, owner-bound password-change proof distinct from sign-in and recovery.
CREATE TABLE IF NOT EXISTS identity_account_password_change (
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 session_id TEXT NOT NULL REFERENCES session(id) ON DELETE CASCADE,
 proof TEXT NOT NULL CHECK(proof IN ('passkey','security-mail')),
 challenge TEXT,
 password_stamp TEXT NOT NULL,
 policy_epoch INTEGER NOT NULL,
 created_ms INTEGER NOT NULL,
 expires_ms INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 state TEXT NOT NULL CHECK(state IN ('pending','consumed','revoked')),
 consumed_nonce TEXT, inbox_session_id TEXT
);
CREATE INDEX IF NOT EXISTS identity_account_password_owner ON identity_account_password_change(user_id,state,expires_ms);
CREATE TABLE IF NOT EXISTS identity_account_settings_attempt (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, day TEXT NOT NULL, created_ms INTEGER NOT NULL, applied_nonce TEXT
);
CREATE INDEX IF NOT EXISTS identity_settings_attempt_day ON identity_account_settings_attempt(kind,day);
CREATE INDEX IF NOT EXISTS identity_settings_attempt_owner ON identity_account_settings_attempt(user_id,kind,day,created_ms);
-- Better Auth password-reset verification stores value=user ID; OAuth authorization
-- codes store JSON {type:"authorization_code",userId,...}. Indexed owner-only revocation
-- prevents scanning unrelated identity data on a password change.
CREATE INDEX IF NOT EXISTS identity_verification_owner_value ON verification(value);
CREATE INDEX IF NOT EXISTS identity_verification_oauth_owner ON verification(CASE WHEN json_valid(value) THEN json_extract(value,'$.userId') END) WHERE CASE WHEN json_valid(value) THEN json_extract(value,'$.type') END='authorization_code';
