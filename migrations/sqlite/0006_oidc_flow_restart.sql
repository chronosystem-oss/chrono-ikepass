-- A callback that comes back to an older sign-in tab restarts the sign-in once (docs/dev-notes.md,
-- "実機で見つけた誤り"). The restarted flow is marked so a browser that drops the flow cookie
-- gets the error page instead of a redirect loop.
ALTER TABLE oidc_flows ADD COLUMN restarted INTEGER NOT NULL DEFAULT 0 CHECK (restarted IN (0, 1));
