-- HIBP (Have I Been Pwned) breach exposure tracking.
-- Watchlist of domains/emails to check; results in hibp_exposures.

CREATE TABLE IF NOT EXISTS hibp_watchlist (
    id          SERIAL PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('domain','account')),
    value       TEXT NOT NULL,
    added_at    TIMESTAMPTZ DEFAULT NOW(),
    enabled     BOOLEAN DEFAULT true,
    UNIQUE (kind, value)
);

CREATE TABLE IF NOT EXISTS hibp_exposures (
    id              SERIAL PRIMARY KEY,
    watchlist_id    INTEGER NOT NULL REFERENCES hibp_watchlist(id) ON DELETE CASCADE,
    breach_name     TEXT NOT NULL,
    breach_date     DATE,
    pwn_count       BIGINT,
    data_classes    TEXT[],
    description     TEXT,
    discovered_at   TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE (watchlist_id, breach_name)
);

CREATE INDEX IF NOT EXISTS idx_hibp_watchlist_enabled ON hibp_watchlist (enabled) WHERE enabled = true;
CREATE INDEX IF NOT EXISTS idx_hibp_exposures_watch   ON hibp_exposures (watchlist_id);
