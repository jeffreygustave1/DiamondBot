-- Separate forgot-ID throttles; no raw contact, account ID, ID address or code.
CREATE TABLE IF NOT EXISTS identity_id_recovery_rate (
 scope TEXT NOT NULL,
 bucket INTEGER NOT NULL,
 count INTEGER NOT NULL CHECK(count>0),
 PRIMARY KEY(scope,bucket)
);
CREATE INDEX IF NOT EXISTS identity_id_recovery_rate_bucket ON identity_id_recovery_rate(bucket);
CREATE TABLE IF NOT EXISTS identity_id_recovery_dispatch (
 operation_id TEXT PRIMARY KEY,
 owner_hash TEXT NOT NULL CHECK(length(owner_hash)=64),
 day TEXT NOT NULL,
 created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_id_recovery_dispatch_owner ON identity_id_recovery_dispatch(owner_hash,day);
CREATE INDEX IF NOT EXISTS identity_id_recovery_dispatch_day ON identity_id_recovery_dispatch(day);
