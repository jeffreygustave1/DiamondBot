-- Optional non-destructive external verification for sign-in only.
CREATE TABLE identity_backup_signin (
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE,
 password_stamp TEXT NOT NULL,
 policy_epoch INTEGER NOT NULL,
 contact_kind TEXT NOT NULL CHECK(contact_kind IN ('primary','alias')),
 email TEXT NOT NULL,
 alias_hash TEXT,
 code_hash TEXT NOT NULL,
 created_ms INTEGER NOT NULL,
 expires_ms INTEGER NOT NULL,
 day TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('reserved','sent','failed','consumed')),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 CHECK((contact_kind='primary' AND alias_hash IS NULL) OR (contact_kind='alias' AND length(alias_hash)=64))
);
CREATE INDEX identity_backup_signin_owner_day ON identity_backup_signin(user_id,day,created_ms);
CREATE INDEX identity_backup_signin_day ON identity_backup_signin(day);
