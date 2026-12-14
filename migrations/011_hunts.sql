-- Saved hunts: standing queries that fire Discord alerts on new matches.
-- A hunt is a (q + filter) tuple. cti_hunt_runner.py evaluates every 30
-- min, deduplicates against hunt_alerts, posts new hits to #threat-intel.

CREATE TABLE IF NOT EXISTS hunts (
    id                  SERIAL PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    description         TEXT,
    q                   TEXT,                              -- websearch_to_tsquery string
    severities          TEXT[],                            -- e.g. {'CRITICAL','HIGH'}
    must_have_kev       BOOLEAN NOT NULL DEFAULT false,
    must_have_poc       BOOLEAN NOT NULL DEFAULT false,
    min_epss_percentile NUMERIC(5,4),                       -- e.g. 0.95
    only_my_assets      BOOLEAN NOT NULL DEFAULT false,    -- restrict to asset_vulnerabilities
    enabled             BOOLEAN NOT NULL DEFAULT true,
    last_evaluated_at   TIMESTAMPTZ,
    last_match_count    INTEGER DEFAULT 0,
    notes               TEXT,
    created_at          TIMESTAMPTZ DEFAULT NOW(),
    updated_at          TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hunt_alerts (
    hunt_id     INTEGER NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
    cve_id      TEXT NOT NULL,
    alerted_at  TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (hunt_id, cve_id)
);

CREATE INDEX IF NOT EXISTS idx_hunt_alerts_cve ON hunt_alerts (cve_id);
