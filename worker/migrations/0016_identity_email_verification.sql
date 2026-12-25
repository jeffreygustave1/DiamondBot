-- Authenticated backup-email verification. No account data is changed by migration.
CREATE TABLE IF NOT EXISTS identity_email_challenge (
  user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
  challenge_id TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
  state TEXT NOT NULL CHECK(state IN ('reserved','sent','failed','consumed')),
  day TEXT NOT NULL,
  daily_count INTEGER NOT NULL CHECK(daily_count BETWEEN 1 AND 5)
);
CREATE TABLE IF NOT EXISTS identity_email_budget (
  day TEXT PRIMARY KEY,
  reserved_count INTEGER NOT NULL CHECK(reserved_count BETWEEN 0 AND 200)
);
