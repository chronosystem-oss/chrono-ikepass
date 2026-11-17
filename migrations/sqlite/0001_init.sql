-- ikepass initial schema (design §5.1).
-- ids: UUIDv7 as 16-byte BLOB. Timestamps: INTEGER Unix milliseconds (UTC).
-- JSON columns are TEXT holding a JSON document.

CREATE TABLE users (
    id              BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    iss             TEXT    NOT NULL,
    sub             TEXT    NOT NULL,
    login_base      TEXT    NOT NULL,
    email           TEXT,
    display_name    TEXT,
    groups          TEXT    NOT NULL DEFAULT '[]',
    vpn_class       TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    last_login_at   INTEGER,
    CONSTRAINT users_iss_sub_key UNIQUE (iss, sub),
    CONSTRAINT users_login_base_key UNIQUE (login_base)
);

CREATE TABLE devices (
    id                  BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    user_id             BLOB    NOT NULL REFERENCES users (id),
    login_name          TEXT    NOT NULL,
    suffix              TEXT    NOT NULL,
    label               TEXT    NOT NULL,
    os                  TEXT    NOT NULL
        CHECK (os IN ('ios', 'ipados', 'macos', 'windows', 'android', 'other')),
    status              TEXT    NOT NULL
        CHECK (status IN ('pending_admin', 'active', 'revoked', 'expired')),
    -- AES-256-GCM of the NT hash; NULL once revoked/expired (crypto-shred).
    nt_hash_ct          BLOB,
    nt_hash_nonce       BLOB    CHECK (nt_hash_nonce IS NULL OR length(nt_hash_nonce) = 12),
    key_id              TEXT,
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER NOT NULL,
    revoked_at          INTEGER,
    revoked_by          TEXT,
    revoke_reason       TEXT,
    replaces_device_id  BLOB    REFERENCES devices (id),
    first_connect_at    INTEGER,
    last_connect_at     INTEGER,
    CONSTRAINT devices_login_name_key UNIQUE (login_name),
    CONSTRAINT devices_user_suffix_key UNIQUE (user_id, suffix),
    CHECK ((nt_hash_ct IS NULL) = (nt_hash_nonce IS NULL)),
    CHECK ((nt_hash_ct IS NULL) = (key_id IS NULL))
);
CREATE INDEX devices_user_status_idx ON devices (user_id, status);
CREATE INDEX devices_status_expires_idx ON devices (status, expires_at);
CREATE INDEX devices_replaces_idx ON devices (replaces_device_id);

CREATE TABLE approvals (
    id          BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    device_id   BLOB    NOT NULL REFERENCES devices (id),
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    revoked_at  INTEGER,
    auth_time   INTEGER,
    acr         TEXT,
    amr         TEXT    NOT NULL DEFAULT '[]',
    vpn_class   TEXT,
    ip          TEXT,
    country     TEXT,
    asn         TEXT,
    CHECK (expires_at > created_at)
);
CREATE INDEX approvals_device_expires_idx ON approvals (device_id, expires_at);

CREATE TABLE sessions (
    id                  BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    device_id           BLOB    NOT NULL REFERENCES devices (id),
    nas_id              TEXT    NOT NULL,
    acct_session_id     TEXT    NOT NULL,
    framed_ip           TEXT,
    calling_station     TEXT,
    started_at          INTEGER NOT NULL,
    last_interim_at     INTEGER,
    stopped_at          INTEGER,
    terminate_cause     TEXT,
    flags               TEXT    NOT NULL DEFAULT '[]',
    CONSTRAINT sessions_nas_acct_key UNIQUE (nas_id, acct_session_id)
);
CREATE INDEX sessions_device_idx ON sessions (device_id, started_at);
CREATE INDEX sessions_open_idx ON sessions (last_interim_at) WHERE stopped_at IS NULL;

CREATE TABLE download_tokens (
    token_sha256    BLOB    NOT NULL PRIMARY KEY CHECK (length(token_sha256) = 32),
    device_id       BLOB    NOT NULL REFERENCES devices (id),
    -- Browser session the token is bound to (design §2.4).
    session_id      TEXT    NOT NULL,
    -- Encrypted one-time payload (the device secret) until used or expired.
    payload_ct      BLOB,
    payload_nonce   BLOB,
    key_id          TEXT,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    used_at         INTEGER,
    CHECK ((payload_ct IS NULL) = (payload_nonce IS NULL))
);
CREATE INDEX download_tokens_expires_idx ON download_tokens (expires_at);
CREATE INDEX download_tokens_device_idx ON download_tokens (device_id);

-- Append-only, hash-chained (design §8.3). seq orders the chain.
CREATE TABLE audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    actor_type  TEXT    NOT NULL CHECK (actor_type IN ('user', 'admin', 'system', 'radius', 'api')),
    actor_id    TEXT,
    action      TEXT    NOT NULL,
    target      TEXT,
    result      TEXT    NOT NULL,
    ip          TEXT,
    details     TEXT    NOT NULL DEFAULT '{}',
    prev_hash   BLOB    NOT NULL CHECK (length(prev_hash) = 32),
    hash        BLOB    NOT NULL CHECK (length(hash) = 32),
    CONSTRAINT audit_log_hash_key UNIQUE (hash)
);
CREATE INDEX audit_log_ts_idx ON audit_log (ts);
CREATE INDEX audit_log_target_idx ON audit_log (target, ts);

-- Retention may delete old rows; nothing may rewrite one.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TABLE outbox (
    id              BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    channel         TEXT    NOT NULL CHECK (channel IN ('email', 'webhook')),
    event           TEXT    NOT NULL,
    recipient       TEXT    NOT NULL,
    payload         TEXT    NOT NULL,
    created_at      INTEGER NOT NULL,
    next_attempt_at INTEGER NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    sent_at         INTEGER,
    dead_at         INTEGER
);
CREATE INDEX outbox_pending_idx ON outbox (next_attempt_at) WHERE sent_at IS NULL AND dead_at IS NULL;

CREATE TABLE idempotency_keys (
    user_id         BLOB    NOT NULL REFERENCES users (id),
    idem_key        TEXT    NOT NULL,
    request_sha256  BLOB    NOT NULL CHECK (length(request_sha256) = 32),
    response        TEXT,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    PRIMARY KEY (user_id, idem_key)
);
CREATE INDEX idempotency_keys_expires_idx ON idempotency_keys (expires_at);

CREATE TABLE admin_tokens (
    id              BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    name            TEXT    NOT NULL,
    token_sha256    BLOB    NOT NULL CHECK (length(token_sha256) = 32),
    scopes          TEXT    NOT NULL DEFAULT '[]',
    created_at      INTEGER NOT NULL,
    created_by      TEXT,
    expires_at      INTEGER,
    last_used_at    INTEGER,
    revoked_at      INTEGER,
    CONSTRAINT admin_tokens_name_key UNIQUE (name),
    CONSTRAINT admin_tokens_hash_key UNIQUE (token_sha256)
);

-- Single row written by /readyz to prove the database is writable.
CREATE TABLE health_probe (
    id          INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    checked_at  INTEGER NOT NULL
);
