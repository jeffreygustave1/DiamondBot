-- Optional verified external contact, private like the existing Better Auth user.email.
-- No native placeholder changes, emailVerified changes, subject changes or account merges.
CREATE TABLE IF NOT EXISTS identity_verified_email_alias (
 user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
 email_normalized TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK(email_normalized=lower(trim(email_normalized)) AND length(email_normalized) BETWEEN 3 AND 254),
 lookup_hash TEXT NOT NULL UNIQUE CHECK(length(lookup_hash)=64),
 verified_ms INTEGER NOT NULL
);
-- Exact atomic collision protection in both directions, including concurrent
-- signup or primary-email edits. Normalize existing primary addresses too.
CREATE INDEX IF NOT EXISTS identity_primary_email_normalized ON user(lower(trim(email)));
CREATE TRIGGER IF NOT EXISTS identity_email_alias_no_primary_insert BEFORE INSERT ON identity_verified_email_alias
WHEN EXISTS(SELECT 1 FROM user WHERE lower(trim(email))=NEW.email_normalized COLLATE BINARY)
BEGIN SELECT RAISE(ABORT,'email unavailable'); END;
CREATE TRIGGER IF NOT EXISTS identity_email_alias_no_primary_update BEFORE UPDATE OF email_normalized ON identity_verified_email_alias
WHEN EXISTS(SELECT 1 FROM user WHERE lower(trim(email))=NEW.email_normalized COLLATE BINARY)
BEGIN SELECT RAISE(ABORT,'email unavailable'); END;
CREATE TRIGGER IF NOT EXISTS identity_primary_no_alias_insert BEFORE INSERT ON user
WHEN EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE email_normalized=lower(trim(NEW.email)))
BEGIN SELECT RAISE(ABORT,'email unavailable'); END;
CREATE TRIGGER IF NOT EXISTS identity_primary_no_alias_update BEFORE UPDATE OF email ON user
WHEN EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE email_normalized=lower(trim(NEW.email)))
BEGIN SELECT RAISE(ABORT,'email unavailable'); END;
CREATE TABLE IF NOT EXISTS identity_email_alias_challenge (
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 session_id TEXT NOT NULL REFERENCES session(id) ON DELETE CASCADE,
 action TEXT NOT NULL CHECK(action IN ('link','unlink')),
 proof TEXT NOT NULL CHECK(proof IN ('passkey','security-mail')),
 email_normalized TEXT,
 lookup_hash TEXT,
 old_alias_hash TEXT,
 challenge TEXT,
 password_stamp TEXT NOT NULL,
 policy_epoch INTEGER NOT NULL,
 created_ms INTEGER NOT NULL,
 expires_ms INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 email_attempts INTEGER NOT NULL DEFAULT 0 CHECK(email_attempts BETWEEN 0 AND 5),
 inbox_session_id TEXT,
 state TEXT NOT NULL CHECK(state IN ('pending','sending','sent','consumed','failed','revoked')),
 nonce TEXT,
 email_code_hash TEXT
);
CREATE INDEX IF NOT EXISTS identity_email_alias_challenge_owner ON identity_email_alias_challenge(user_id,state,expires_ms);
CREATE INDEX IF NOT EXISTS identity_email_alias_challenge_expiry ON identity_email_alias_challenge(expires_ms);
CREATE TABLE IF NOT EXISTS identity_email_alias_rate (
 id TEXT PRIMARY KEY,user_id TEXT NOT NULL,kind TEXT NOT NULL,day TEXT NOT NULL,created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_email_alias_rate_day ON identity_email_alias_rate(kind,day);
CREATE INDEX IF NOT EXISTS identity_email_alias_rate_owner ON identity_email_alias_rate(user_id,kind,day,created_ms);
