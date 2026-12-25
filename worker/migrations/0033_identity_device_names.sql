-- Optional member-chosen display label, never an authentication factor.
CREATE TABLE identity_device_name (
 session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 60)
);
