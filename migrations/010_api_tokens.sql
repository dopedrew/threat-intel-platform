-- Scoped API tokens. The master CTI_API_TOKEN env still works (implicit
-- admin scope) — this is for issuing narrower tokens to other systems.
--
-- Storage: only the sha256 hash. The plaintext is shown to the caller
-- exactly once when the token is created.

CREATE TABLE IF NOT EXISTS api_tokens (
    id           SERIAL PRIMARY KEY,
    name         TEXT NOT NULL,                         -- human label, e.g. 'mc-dashboard'
    token_sha256 TEXT NOT NULL UNIQUE,                  -- hex sha256 of the plaintext token
    scopes       TEXT[] NOT NULL DEFAULT '{}',          -- e.g. {'incidents:write','patch:write'}
    created_at   TIMESTAMPTZ DEFAULT NOW(),
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    notes        TEXT
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_active
    ON api_tokens (token_sha256) WHERE revoked_at IS NULL;
