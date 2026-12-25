-- Reversible lock of one DIAMOND issuer session (not the operating system).
-- The formerly issued session token is sealed server-side; a random placeholder
-- makes existing signed cookies unusable at every Better Auth entry point.
CREATE TABLE identity_locked_session (
 session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 sealed_token TEXT NOT NULL,
 token_digest TEXT NOT NULL UNIQUE,
 placeholder_token TEXT NOT NULL UNIQUE,
 locked_ms INTEGER NOT NULL
);
CREATE INDEX identity_locked_session_user ON identity_locked_session(user_id);
CREATE INDEX identity_verification_session_code ON verification(CASE WHEN json_valid(value) THEN json_extract(value,'$.type') END,CASE WHEN json_valid(value) THEN json_extract(value,'$.userId') END,CASE WHEN json_valid(value) THEN json_extract(value,'$.sessionId') END);
CREATE INDEX identity_managed_session_page ON session(userId,createdAt DESC,id DESC);
CREATE VIEW identity_active_trusted_session AS
 SELECT t.* FROM identity_trusted_session t
 WHERE NOT EXISTS(SELECT 1 FROM identity_locked_session l WHERE l.session_id=t.session_id);
CREATE TABLE identity_managed_device_attempt (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 day TEXT NOT NULL, created_ms INTEGER NOT NULL, applied_nonce TEXT
);
CREATE INDEX identity_managed_device_attempt_day ON identity_managed_device_attempt(day);
CREATE INDEX identity_managed_device_attempt_owner ON identity_managed_device_attempt(user_id,day,created_ms);
-- Guard OAuth issuance against a concurrent lock between authorization and insert.
CREATE TRIGGER identity_locked_oauth_access_insert BEFORE INSERT ON oauthAccessToken
 WHEN EXISTS(SELECT 1 FROM identity_locked_session WHERE session_id=NEW.sessionId)
 BEGIN SELECT RAISE(ABORT,'device session locked'); END;
CREATE TRIGGER identity_locked_oauth_refresh_insert BEFORE INSERT ON oauthRefreshToken
 WHEN EXISTS(SELECT 1 FROM identity_locked_session WHERE session_id=NEW.sessionId)
 BEGIN SELECT RAISE(ABORT,'device session locked'); END;
CREATE TRIGGER identity_locked_oauth_access_update BEFORE UPDATE ON oauthAccessToken
 WHEN NEW.revoked IS NULL AND EXISTS(SELECT 1 FROM identity_locked_session WHERE session_id=NEW.sessionId)
 BEGIN SELECT RAISE(ABORT,'device session locked'); END;
CREATE TRIGGER identity_locked_oauth_refresh_update BEFORE UPDATE ON oauthRefreshToken
 WHEN NEW.revoked IS NULL AND EXISTS(SELECT 1 FROM identity_locked_session WHERE session_id=NEW.sessionId)
 BEGIN SELECT RAISE(ABORT,'device session locked'); END;
CREATE TRIGGER identity_locked_authorization_code BEFORE INSERT ON verification
 WHEN CASE WHEN json_valid(NEW.value) THEN json_extract(NEW.value,'$.type') END='authorization_code'
 AND EXISTS(SELECT 1 FROM identity_locked_session WHERE session_id=CASE WHEN json_valid(NEW.value) THEN json_extract(NEW.value,'$.sessionId') END)
 BEGIN SELECT RAISE(ABORT,'device session locked'); END;
CREATE TRIGGER identity_locked_authorization_code_update BEFORE UPDATE ON verification
 WHEN CASE WHEN json_valid(NEW.value) THEN json_extract(NEW.value,'$.type') END='authorization_code'
 AND EXISTS(SELECT 1 FROM identity_locked_session WHERE session_id=CASE WHEN json_valid(NEW.value) THEN json_extract(NEW.value,'$.sessionId') END)
 BEGIN SELECT RAISE(ABORT,'device session locked'); END;
