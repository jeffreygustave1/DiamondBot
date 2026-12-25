-- Only keyed account/network identifiers and bounded rate counters.
CREATE TABLE IF NOT EXISTS identity_recovery_rate(
  scope TEXT NOT NULL,
  bucket INTEGER NOT NULL,
  count INTEGER NOT NULL CHECK(count>0),
  PRIMARY KEY(scope,bucket)
);
CREATE INDEX IF NOT EXISTS identity_recovery_rate_bucket ON identity_recovery_rate(bucket);
