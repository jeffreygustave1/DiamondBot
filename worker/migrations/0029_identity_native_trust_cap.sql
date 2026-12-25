-- Fresh, verified native passkey sign-in remains usable when the account
-- already has ten live trusted sessions, but does not silently evict a device.
-- Existing sessions and previously enrolled devices are unchanged.
DROP TRIGGER identity_native_consume_bootstrap_grant;
CREATE TRIGGER identity_native_consume_bootstrap_grant AFTER INSERT ON session
BEGIN
 INSERT INTO identity_trusted_session(session_id,user_id,created_ms)
 SELECT NEW.id,NEW.userId,CAST(strftime('%s','now') AS INTEGER)*1000
 WHERE EXISTS(SELECT 1 FROM identity_native_bootstrap_grant WHERE token=NEW.token AND user_id=NEW.userId AND purpose='passkey')
 AND (SELECT COUNT(*) FROM identity_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=NEW.userId AND datetime(s.expiresAt)>datetime('now'))<10;
 DELETE FROM identity_native_bootstrap_grant WHERE token=NEW.token;
END;
