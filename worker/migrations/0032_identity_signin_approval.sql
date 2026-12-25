-- Trusted-device review. Existing requests cannot issue a session until Allow.
-- Location is optional coarse trusted edge network region/country, not IP/GPS.
ALTER TABLE identity_pending_signin ADD COLUMN location_country TEXT NOT NULL DEFAULT '';
ALTER TABLE identity_pending_signin ADD COLUMN location_region TEXT NOT NULL DEFAULT '';
ALTER TABLE identity_pending_signin ADD COLUMN approved_session_id TEXT;
ALTER TABLE identity_pending_signin ADD COLUMN approved_ms INTEGER;
