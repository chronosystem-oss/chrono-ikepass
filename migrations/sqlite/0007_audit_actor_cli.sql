-- `ikepass admin device ...` run on the host is audited with actor_type 'cli' (design §4.4).
-- SQLite cannot change a CHECK constraint in place, so the table is rebuilt with every row,
-- seq and hash unchanged (the chain does not depend on the table).

CREATE TABLE audit_log_new (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    actor_type  TEXT    NOT NULL CHECK (actor_type IN ('user', 'admin', 'system', 'radius', 'api', 'cli')),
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
INSERT INTO audit_log_new (seq, ts, actor_type, actor_id, action, target, result, ip, details, prev_hash, hash)
    SELECT seq, ts, actor_type, actor_id, action, target, result, ip, details, prev_hash, hash FROM audit_log;
-- Carry the AUTOINCREMENT counter over so seq never goes back after retention emptied the tail.
DELETE FROM sqlite_sequence WHERE name = 'audit_log_new';
INSERT INTO sqlite_sequence (name, seq) SELECT 'audit_log_new', seq FROM sqlite_sequence WHERE name = 'audit_log';
DROP TABLE audit_log;
ALTER TABLE audit_log_new RENAME TO audit_log;
CREATE INDEX audit_log_ts_idx ON audit_log (ts);
CREATE INDEX audit_log_target_idx ON audit_log (target, ts);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
