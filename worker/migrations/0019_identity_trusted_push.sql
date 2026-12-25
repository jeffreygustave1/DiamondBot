-- Opt-in, session-scoped Web Push. No existing identity data is changed.
CREATE TABLE IF NOT EXISTS identity_trusted_push (
 session_id TEXT PRIMARY KEY REFERENCES identity_trusted_session(session_id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 endpoint TEXT NOT NULL UNIQUE CHECK(length(endpoint) BETWEEN 1 AND 2048),
 p256dh TEXT NOT NULL CHECK(length(p256dh)=87),
 auth TEXT NOT NULL CHECK(length(auth)=22),
 vapid_public_key TEXT NOT NULL CHECK(length(vapid_public_key)=87),
 expires_ms INTEGER,
 created_ms INTEGER NOT NULL,
 updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_trusted_push_owner ON identity_trusted_push(user_id,updated_ms);
-- Each pending sign-in can reserve at most one dispatch, even under concurrency.
-- Deliberately no FK to the challenge/session/account: removal must not refund a daily quota.
CREATE TABLE IF NOT EXISTS identity_push_dispatch (
 challenge_id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL,
 day TEXT NOT NULL,
 created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_push_dispatch_day ON identity_push_dispatch(day);
CREATE INDEX IF NOT EXISTS identity_push_dispatch_owner_day ON identity_push_dispatch(user_id,day,created_ms);
