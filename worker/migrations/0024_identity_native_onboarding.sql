-- Native-first v2: durable limited-account onboarding security notice.
-- Existing active native accounts and v1 in-flight activation rows are unchanged.
CREATE TABLE IF NOT EXISTS identity_native_onboarding_intent (
 email TEXT PRIMARY KEY, created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS identity_native_onboarding_notice (
 user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
 notice_id TEXT NOT NULL UNIQUE, created_ms INTEGER NOT NULL,
 subject TEXT NOT NULL, body TEXT NOT NULL, read_ms INTEGER, completed_ms INTEGER,
 credential_id TEXT UNIQUE, credential_key TEXT, credential_counter INTEGER
);

