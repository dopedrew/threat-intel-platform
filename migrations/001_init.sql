-- Initial schema for the threat intelligence database.
-- Apply: psql "$DATABASE_URL" -f migrations/001_init.sql
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id                 SERIAL PRIMARY KEY,
    cve_id             TEXT NOT NULL UNIQUE,
    vendor             TEXT,
    product            TEXT,
    description        TEXT,
    severity           TEXT,
    cvss_score         NUMERIC(4,1),
    exploited          BOOLEAN DEFAULT false,
    kev                BOOLEAN DEFAULT false,
    published_at       TIMESTAMPTZ,
    added_to_kev       TIMESTAMPTZ,
    source             TEXT,
    raw                JSONB,
    -- KEV-native columns (populated by ingest, copied to vendor/published_at by enrichment)
    vendor_project     TEXT,
    date_added         DATE,
    due_date           DATE,
    ransomware_use     TEXT,
    short_desc         TEXT,
    required_action    TEXT,
    published_date     DATE,
    -- Enrichment columns
    attack_techniques  JSONB DEFAULT '[]'::jsonb,
    linked_actors      JSONB DEFAULT '[]'::jsonb,
    technique_ids      TEXT[],
    enriched_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ DEFAULT now(),
    updated_at         TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_vuln_cve              ON vulnerabilities (cve_id);
CREATE INDEX IF NOT EXISTS idx_vuln_kev              ON vulnerabilities (kev);
CREATE INDEX IF NOT EXISTS idx_vuln_date             ON vulnerabilities (published_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_attack_techniques ON vulnerabilities USING gin (attack_techniques);
CREATE INDEX IF NOT EXISTS idx_vuln_technique_ids     ON vulnerabilities USING gin (technique_ids);

CREATE TABLE IF NOT EXISTS threat_actors (
    id           SERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    aliases      TEXT[],
    motivation   TEXT,
    origin       TEXT,
    description  TEXT,
    first_seen   DATE,
    last_seen    DATE,
    source       TEXT,
    raw          JSONB,
    created_at   TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mitre_techniques (
    id            SERIAL PRIMARY KEY,
    technique_id  VARCHAR(20) NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    tactic        TEXT[],
    description   TEXT,
    url           TEXT,
    deprecated    BOOLEAN DEFAULT false,
    created_at    TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS actor_techniques (
    id               SERIAL PRIMARY KEY,
    actor_stix_id    TEXT NOT NULL,
    technique_id     VARCHAR(20) NOT NULL,
    relationship_id  TEXT,
    UNIQUE (actor_stix_id, technique_id)
);
CREATE INDEX IF NOT EXISTS idx_at_actor ON actor_techniques (actor_stix_id);
CREATE INDEX IF NOT EXISTS idx_at_tech  ON actor_techniques (technique_id);

CREATE TABLE IF NOT EXISTS incidents (
    id                SERIAL PRIMARY KEY,
    title             TEXT NOT NULL,
    summary           TEXT,
    severity          TEXT,
    type              TEXT DEFAULT 'incident',
    status            TEXT DEFAULT 'open',
    cves              TEXT[],
    actors            TEXT[],
    affected_systems  TEXT[],
    mitre_techniques  TEXT[],
    source_url        TEXT,
    source            TEXT,
    notes             TEXT,
    occurred_at       TIMESTAMPTZ,
    resolved_at       TIMESTAMPTZ,
    raw               JSONB,
    created_at        TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS intel_feed (
    id           SERIAL PRIMARY KEY,
    type         TEXT NOT NULL,
    ref_id       TEXT NOT NULL UNIQUE,
    title        TEXT,
    description  TEXT,
    severity     TEXT,
    tags         TEXT[],
    source       TEXT,
    occurred_at  TIMESTAMPTZ,
    raw          JSONB,
    created_at   TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_feed_date ON intel_feed (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_feed_type ON intel_feed (type);

CREATE TABLE IF NOT EXISTS patch_tracker (
    id           SERIAL PRIMARY KEY,
    cve_id       VARCHAR(50) NOT NULL,
    -- Live values: pending, open, in_progress, patched, accepted_risk, wont_fix
    status       VARCHAR(50) NOT NULL DEFAULT 'open',
    priority     VARCHAR(20) DEFAULT 'medium',
    assigned_to  VARCHAR(100) DEFAULT 'Andrew',
    notes        TEXT,
    patched_at   TIMESTAMP,
    created_at   TIMESTAMPTZ DEFAULT now(),
    updated_at   TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_patch_tracker_cve    ON patch_tracker (cve_id);
CREATE INDEX IF NOT EXISTS idx_patch_tracker_status ON patch_tracker (status);

CREATE TABLE IF NOT EXISTS kev_velocity (
    id              SERIAL PRIMARY KEY,
    cve_id          TEXT NOT NULL,
    velocity_score  NUMERIC(3,1) NOT NULL,
    time_to_kev     NUMERIC(3,1),
    poc_score       NUMERIC(3,1),
    cvss_score_pts  NUMERIC(3,1),
    ransomware_pts  NUMERIC(3,1),
    poc_repo_count  INTEGER DEFAULT 0,
    computed_at     TIMESTAMPTZ DEFAULT now(),
    UNIQUE (cve_id, computed_at)
);

CREATE TABLE IF NOT EXISTS honeypot_hits (
    id           SERIAL PRIMARY KEY,
    token_type   TEXT,
    triggered_at TIMESTAMP,
    src_ip       TEXT,
    user_agent   TEXT,
    geo_country  TEXT,
    geo_city     TEXT,
    raw_payload  JSONB,
    created_at   TIMESTAMP DEFAULT now()
);
