-- Operator-reviewed isolated Cloud Identity schema only; not in production migration directory.
CREATE TABLE IF NOT EXISTS cloud_identity_pending(token_hash TEXT PRIMARY KEY,authorize_url TEXT NOT NULL,expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS cloud_identity_pending_expiry ON cloud_identity_pending(expires_at);
