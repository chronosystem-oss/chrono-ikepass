-- M3: step-up for approvals and the DAE (RFC 5176) queue (design §2.5, §2.8).

-- oidc_flows.purpose gains 'approve'. SQLite cannot alter a CHECK, so the table is rebuilt;
-- rows are short lived (10 minutes).
CREATE TABLE oidc_flows_new (
    state_sha256    BLOB    NOT NULL PRIMARY KEY CHECK (length(state_sha256) = 32),
    nonce           TEXT    NOT NULL,
    pkce_verifier   TEXT    NOT NULL,
    purpose         TEXT    NOT NULL CHECK (purpose IN ('login', 'issue', 'approve')),
    return_to       TEXT    NOT NULL,
    max_age_secs    INTEGER,
    prompt_login    INTEGER NOT NULL DEFAULT 0 CHECK (prompt_login IN (0, 1)),
    acr_values      TEXT    NOT NULL DEFAULT '[]',
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL
);
INSERT INTO oidc_flows_new SELECT state_sha256, nonce, pkce_verifier, purpose, return_to, max_age_secs,
    prompt_login, acr_values, created_at, expires_at FROM oidc_flows;
DROP TABLE oidc_flows;
ALTER TABLE oidc_flows_new RENAME TO oidc_flows;
CREATE INDEX oidc_flows_expires_idx ON oidc_flows (expires_at);

-- One Disconnect-Request per row. Written in the same transaction as the change that
-- needs it (revoke, approval revoke, scheduler), sent by the DAE worker after commit.
-- Rows left unfinished by a restart are sent again.
CREATE TABLE dae_requests (
    id                  BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    session_id          BLOB    NOT NULL REFERENCES sessions (id),
    device_id           BLOB    NOT NULL REFERENCES devices (id),
    -- [[nas]].name
    nas_id              TEXT    NOT NULL,
    user_name           TEXT    NOT NULL,
    acct_session_id     TEXT    NOT NULL,
    reason              TEXT    NOT NULL,
    created_at          INTEGER NOT NULL,
    next_attempt_at     INTEGER NOT NULL,
    -- Packets sent (first transmission plus retransmissions).
    attempts            INTEGER NOT NULL DEFAULT 0,
    done_at             INTEGER,
    result              TEXT    CHECK (result IN ('ack', 'nak', 'timeout', 'error')),
    error_cause         INTEGER,
    CHECK ((done_at IS NULL) = (result IS NULL))
);
CREATE INDEX dae_requests_pending_idx ON dae_requests (next_attempt_at) WHERE done_at IS NULL;
CREATE INDEX dae_requests_session_idx ON dae_requests (session_id, done_at);
CREATE INDEX dae_requests_device_idx ON dae_requests (device_id);

CREATE INDEX approvals_expires_idx ON approvals (expires_at);
CREATE INDEX sessions_stopped_idx ON sessions (stopped_at);
