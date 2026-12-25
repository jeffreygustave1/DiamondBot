-- Additive staged QR cross-device sign-in; no existing user or trust changes.
CREATE TABLE identity_qr_request (
 request_id TEXT PRIMARY KEY,
 requester_hash TEXT NOT NULL UNIQUE,
 request_device TEXT NOT NULL,
 created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','approved','denied','consumed','cancelled')),
 poll_count INTEGER NOT NULL DEFAULT 0, last_poll_ms INTEGER,
 approver_user_id TEXT REFERENCES user(id) ON DELETE SET NULL,
 approver_session_id TEXT REFERENCES session(id) ON DELETE SET NULL,
 approver_credential_id TEXT, policy_epoch INTEGER,
 challenge TEXT, challenge_expires_ms INTEGER, option_count INTEGER NOT NULL DEFAULT 0,
 assertion_attempts INTEGER NOT NULL DEFAULT 0,
 approval_nonce TEXT, approved_ms INTEGER, consumed_ms INTEGER
);
CREATE INDEX identity_qr_request_expiry ON identity_qr_request(expires_ms);
CREATE INDEX identity_qr_approver ON identity_qr_request(approver_user_id,expires_ms);
CREATE TABLE identity_qr_budget (
 scope TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL, ceiling INTEGER NOT NULL,
 PRIMARY KEY(scope,day), CONSTRAINT qr_daily_budget CHECK(count BETWEEN 0 AND ceiling AND ceiling BETWEEN 1 AND 5000)
);
CREATE INDEX identity_qr_budget_day ON identity_qr_budget(day);

