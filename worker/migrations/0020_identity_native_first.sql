-- Staged native first-account activation. Does not change or verify existing users.
CREATE TABLE identity_native_bootstrap_grant (
 token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE, expires_ms INTEGER NOT NULL, purpose TEXT NOT NULL CHECK(purpose IN ('bootstrap','activate','passkey','recover'))
);
-- Internal placeholder addresses are not deliverable and never standard sign-in.
-- Only an explicitly authorized native signup request may create its one genuine
-- bootstrap session. That session token is never shared with the browser.
CREATE TRIGGER identity_native_block_direct_session BEFORE INSERT ON session
WHEN EXISTS(SELECT 1 FROM user WHERE id=NEW.userId AND lower(email) LIKE '%@identity.diamond.invalid')
 AND NOT EXISTS(SELECT 1 FROM identity_native_bootstrap_grant WHERE token=NEW.token AND user_id=NEW.userId AND expires_ms>CAST(strftime('%s','now') AS INTEGER)*1000 AND (purpose<>'bootstrap' OR NOT EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=NEW.userId)))
 AND NOT EXISTS(SELECT 1 FROM identity_session_grant g JOIN identity_native_account n ON n.user_id=g.user_id JOIN identity_signin_policy p ON p.user_id=g.user_id AND p.epoch=g.policy_epoch WHERE g.token=NEW.token AND g.user_id=NEW.userId AND g.expires_ms>CAST(strftime('%s','now') AS INTEGER)*1000)
BEGIN SELECT RAISE(ABORT,'native device proof required'); END;
CREATE TRIGGER identity_native_consume_bootstrap_grant AFTER INSERT ON session
BEGIN
 INSERT INTO identity_trusted_session(session_id,user_id,created_ms)
 SELECT NEW.id,NEW.userId,CAST(strftime('%s','now') AS INTEGER)*1000 WHERE EXISTS(SELECT 1 FROM identity_native_bootstrap_grant WHERE token=NEW.token AND user_id=NEW.userId AND purpose='passkey');
 DELETE FROM identity_native_bootstrap_grant WHERE token=NEW.token;
END;
CREATE TABLE identity_native_first (
 user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
 session_id TEXT NOT NULL UNIQUE REFERENCES session(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE, created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('created','registered','proven','activated')),
 challenge TEXT, challenge_kind TEXT CHECK(challenge_kind IN ('registration','assertion')),
 challenge_expires_ms INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
 credential_id TEXT UNIQUE, credential_key TEXT, credential_counter INTEGER,
 proven_ms INTEGER, activation_id TEXT UNIQUE, activation_expires_ms INTEGER,
 activation_attempts INTEGER NOT NULL DEFAULT 0
);
-- Durable distinction: native activation is not emailVerified or phone proof.
CREATE TABLE identity_native_account (
 user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
 credential_id TEXT NOT NULL UNIQUE, credential_key TEXT NOT NULL,
 credential_counter INTEGER NOT NULL, verified_device_ms INTEGER NOT NULL,
 activated_ms INTEGER NOT NULL
);


CREATE TABLE identity_native_recovery_code (
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE, code_hash TEXT NOT NULL, created_ms INTEGER NOT NULL, consumed_ms INTEGER, consumed_id TEXT, PRIMARY KEY(user_id,code_hash)
);
CREATE TABLE identity_native_return (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE,
 password_stamp TEXT NOT NULL, policy_epoch INTEGER NOT NULL, challenge TEXT NOT NULL, expires_ms INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL CHECK(state IN ('pending','consumed'))
);
CREATE INDEX identity_native_return_owner ON identity_native_return(user_id,expires_ms);
CREATE TABLE identity_native_recovery (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE,
 password_stamp TEXT NOT NULL, policy_epoch INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('created','registered','proven','consumed')),
 challenge TEXT, challenge_kind TEXT, challenge_expires_ms INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
 credential_id TEXT, credential_key TEXT, credential_counter INTEGER
);
CREATE INDEX identity_native_recovery_owner ON identity_native_recovery(user_id,expires_ms);

CREATE TABLE identity_native_rate (
 bucket TEXT NOT NULL, window INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(bucket,window)
);
CREATE INDEX identity_native_rate_window ON identity_native_rate(window);

CREATE TABLE identity_native_start_budget (
 bucket TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(bucket,day)
);
