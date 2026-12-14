-- Audit log of every successful mutating request.
-- Captures who (master / scoped token name), what action, on which target,
-- and a redacted snapshot of the request body.

CREATE TABLE IF NOT EXISTS audit_log (
    id           BIGSERIAL PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor        TEXT NOT NULL,        -- 'master' | scoped token name | 'anonymous'
    actor_kind   TEXT NOT NULL,        -- 'master' | 'scoped' | 'anonymous'
    method       TEXT NOT NULL,        -- POST/PUT/DELETE
    path         TEXT NOT NULL,        -- e.g. /api/incidents
    status       INTEGER,
    target_kind  TEXT,                 -- e.g. 'incident' | 'asset' | 'webhook'
    target_id    TEXT,                 -- best-effort entity id (or null)
    payload      JSONB,                -- redacted request body
    ip           TEXT,                 -- client IP (X-Forwarded-For aware via trust proxy)
    user_agent   TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_occurred ON audit_log (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor    ON audit_log (actor);
CREATE INDEX IF NOT EXISTS idx_audit_target   ON audit_log (target_kind, target_id);
