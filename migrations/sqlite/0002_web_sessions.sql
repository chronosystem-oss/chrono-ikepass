-- M1: browser sessions and in-flight OIDC logins (design §4.3, threat-model A8).

-- Server-side session. The cookie carries a random token; only its SHA-256 is stored.
CREATE TABLE web_sessions (
    id              BLOB    NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    token_sha256    BLOB    NOT NULL CHECK (length(token_sha256) = 32),
    user_id         BLOB    NOT NULL REFERENCES users (id),
    -- Synchronizer token for state-changing forms.
    csrf_token      TEXT    NOT NULL,
    is_admin        INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    auth_time       INTEGER,
    acr             TEXT,
    amr             TEXT    NOT NULL DEFAULT '[]',
    -- Set by a step-up login (prompt=login / max_age); e.g. 'issue'.
    fresh_purpose   TEXT,
    fresh_until     INTEGER,
    ip              TEXT,
    user_agent      TEXT,
    created_at      INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    CONSTRAINT web_sessions_token_key UNIQUE (token_sha256)
);
CREATE INDEX web_sessions_user_idx ON web_sessions (user_id);
CREATE INDEX web_sessions_expires_idx ON web_sessions (expires_at);

-- Authorization requests waiting for /oidc/callback. Single use, short lived.
CREATE TABLE oidc_flows (
    state_sha256    BLOB    NOT NULL PRIMARY KEY CHECK (length(state_sha256) = 32),
    nonce           TEXT    NOT NULL,
    pkce_verifier   TEXT    NOT NULL,
    purpose         TEXT    NOT NULL CHECK (purpose IN ('login', 'issue')),
    return_to       TEXT    NOT NULL,
    -- NULL = no max_age sent; with prompt_login = 1 the IdP was asked to re-authenticate.
    max_age_secs    INTEGER,
    prompt_login    INTEGER NOT NULL DEFAULT 0 CHECK (prompt_login IN (0, 1)),
    acr_values      TEXT    NOT NULL DEFAULT '[]',
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL
);
CREATE INDEX oidc_flows_expires_idx ON oidc_flows (expires_at);
