-- M5: notification delivery, expiry reminders, audit export and per-user locale
-- (design §8.3, §8.6).

-- Language of the user's notifications: the UI language at the last sign-in.
ALTER TABLE users ADD COLUMN locale TEXT CHECK (locale IS NULL OR locale IN ('ja', 'en'));

-- Credential expiry reminders (14 and 3 days before), each sent once.
ALTER TABLE devices ADD COLUMN remind14_at INTEGER;
ALTER TABLE devices ADD COLUMN remind3_at INTEGER;
CREATE INDEX devices_reminder_idx ON devices (status, expires_at) WHERE remind3_at IS NULL;

-- Template language of an email row; NULL for webhooks (JSON).
ALTER TABLE outbox ADD COLUMN locale TEXT CHECK (locale IS NULL OR locale IN ('ja', 'en'));

-- Last audit_log.seq written to the JSON Lines export (stdout / syslog). At-least-once.
CREATE TABLE audit_export (
    id          INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    last_seq    INTEGER NOT NULL
);

CREATE INDEX sessions_open_nas_idx ON sessions (nas_id) WHERE stopped_at IS NULL;
