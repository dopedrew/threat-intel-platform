-- Asset → vulnerability matching.
-- assets is the inventory of things you actually run; asset_vulnerabilities
-- is the materialized join (vendor+product match against vulnerabilities).
-- The matcher rebuilds asset_vulnerabilities periodically.

CREATE TABLE IF NOT EXISTS assets (
    id           SERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    type         TEXT,                                    -- service | library | host | container | application
    vendor       TEXT,                                    -- ILIKE pattern, e.g. 'expressjs'
    product      TEXT NOT NULL,                           -- ILIKE pattern, e.g. 'express'
    version      TEXT,                                    -- free-form, optional
    criticality  TEXT NOT NULL DEFAULT 'medium',          -- critical | high | medium | low
    environment  TEXT,                                    -- prod | staging | dev
    owner        TEXT,
    notes        TEXT,
    created_at   TIMESTAMPTZ DEFAULT NOW(),
    updated_at   TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS asset_vulnerabilities (
    id          BIGSERIAL PRIMARY KEY,
    asset_id    INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    cve_id      TEXT NOT NULL,
    match_type  TEXT,                                     -- vendor_product_exact | product_only_fuzzy
    confidence  TEXT NOT NULL DEFAULT 'medium',
    matched_at  TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE (asset_id, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_asset_vulns_cve   ON asset_vulnerabilities (cve_id);
CREATE INDEX IF NOT EXISTS idx_asset_vulns_asset ON asset_vulnerabilities (asset_id);

-- cve_alerts: dedup state for cti_priority_alert.py
CREATE TABLE IF NOT EXISTS cve_alerts (
    id          BIGSERIAL PRIMARY KEY,
    cve_id      TEXT NOT NULL,
    alert_kind  TEXT NOT NULL,    -- new_kev | exploitable | exposure
    sent_at     TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE (cve_id, alert_kind)
);
