-- Native DIAMOND ID support. Recovery email remains the account email.
ALTER TABLE user ADD COLUMN username TEXT;
ALTER TABLE user ADD COLUMN displayUsername TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS user_username_unique ON user(username COLLATE NOCASE) WHERE username IS NOT NULL;
