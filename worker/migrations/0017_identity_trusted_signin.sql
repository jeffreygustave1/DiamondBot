-- Opt-in only; no existing account changes.
CREATE TABLE IF NOT EXISTS identity_signin_policy (
 user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE, enrolled_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS identity_trusted_session (
 session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_trusted_session_user ON identity_trusted_session(user_id);
CREATE TABLE IF NOT EXISTS identity_device_enrollment (
 session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 challenge_id TEXT NOT NULL UNIQUE, email TEXT NOT NULL, code_hash TEXT NOT NULL,
 created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, day TEXT NOT NULL, daily_count INTEGER NOT NULL, consumed_nonce TEXT
);
CREATE TABLE IF NOT EXISTS identity_device_budget (day TEXT PRIMARY KEY, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS identity_pending_signin (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE, password_stamp TEXT NOT NULL,
 created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_pending_signin_user ON identity_pending_signin(user_id,created_ms);
CREATE TABLE IF NOT EXISTS identity_signin_budget (
 bucket TEXT NOT NULL, window INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(bucket,window)
);
CREATE INDEX IF NOT EXISTS identity_signin_budget_window ON identity_signin_budget(window);


-- A credential-path race cannot bypass the policy between hook and session INSERT.
-- This guard is deliberately independent of the feature flag once a member
-- explicitly opts in. Rollback requires the reviewed recovery procedure.
CREATE TABLE IF NOT EXISTS identity_session_grant (
 token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE, expires_ms INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS identity_mfa_require_grant BEFORE INSERT ON session
WHEN EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=NEW.userId)
 AND NOT EXISTS(SELECT 1 FROM identity_session_grant WHERE token=NEW.token AND user_id=NEW.userId AND expires_ms>CAST(strftime('%s','now') AS INTEGER)*1000)
BEGIN SELECT RAISE(ABORT,'trusted device proof required'); END;
CREATE TRIGGER IF NOT EXISTS identity_mfa_consume_grant AFTER INSERT ON session
BEGIN DELETE FROM identity_session_grant WHERE token=NEW.token; END;
