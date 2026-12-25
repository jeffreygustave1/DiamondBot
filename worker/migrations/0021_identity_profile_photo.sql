-- Owner-only photo storage; no public avatar URL or identity-record changes.
CREATE TABLE IF NOT EXISTS identity_profile_photo (
 user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE,
 jpeg BLOB NOT NULL CHECK(typeof(jpeg)='blob' AND length(jpeg) BETWEEN 16 AND 131072),
 width INTEGER NOT NULL CHECK(width BETWEEN 1 AND 512),
 height INTEGER NOT NULL CHECK(height BETWEEN 1 AND 512),
 updated_ms INTEGER NOT NULL
);
-- No user FK: account removal cannot refund the daily global quota.
CREATE TABLE IF NOT EXISTS identity_profile_photo_write (
 operation_id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL,
 day TEXT NOT NULL,
 created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_photo_write_day ON identity_profile_photo_write(day);
CREATE INDEX IF NOT EXISTS identity_photo_write_owner_day ON identity_profile_photo_write(user_id,day,created_ms);
