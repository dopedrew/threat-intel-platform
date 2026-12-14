-- 020_tooling.sql
--
-- Offensive tooling as a first-class entity.
--
-- WHY: until now a tool existed in this platform only as a string inside
-- intel_feed titles. ARTEX had 24 feed items across 6 sources, named four
-- actors and three victim orgs, and none of it was queryable or linkable.
-- The ARTEX brief of 2026-11-17 had to derive all of that with regexes.
--
-- Two populations share this table, and they behave very differently:
--   * source='mitre-attack' — the 842 live tool/malware objects in the
--     enterprise bundle. Authoritative, richly linked, and years behind.
--   * source='watchlist'    — emerging frameworks MITRE has not catalogued.
--     Hand-curated from data/tooling_watchlist.json. This is where ARTEX
--     lives, and it is the reason the table exists at all.
--
-- Idempotent. Pattern follows 019_cve_remediation.sql: no FKs, because the
-- natural keys are bulk-upserted by ingest jobs and a child row must never
-- block a parent refresh.

CREATE TABLE IF NOT EXISTS tooling (
    id            SERIAL PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    aliases       TEXT[] NOT NULL DEFAULT '{}',
    -- 'malware' and 'tool' are ATT&CK's own STIX types. 'framework' is ours,
    -- for the agentic offensive suites that are neither.
    kind          TEXT NOT NULL DEFAULT 'tool',
    description   TEXT,
    platforms     TEXT[] NOT NULL DEFAULT '{}',
    -- NULL for anything not in ATT&CK, which is most of what we care about.
    attack_id     TEXT,
    stix_id       TEXT UNIQUE,
    source        TEXT NOT NULL,
    -- Drives the default list view: the handful being actively tracked.
    watched       BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen    DATE,
    last_seen     DATE,
    reference_url TEXT,
    -- Postgres regex defining what counts as a mention of this tool, written by
    -- tooling_ingest.py. Stored rather than re-derived so the ingest's counts and
    -- the detail page's mention list can never disagree.
    feed_pattern    TEXT,
    -- Feed evidence, refreshed by tooling_ingest.py for watched rows only.
    -- Storing it keeps the list view to one query instead of 842.
    feed_count      INTEGER NOT NULL DEFAULT 0,
    feed_checked_at TIMESTAMPTZ,
    raw           JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- CREATE TABLE IF NOT EXISTS is a no-op on an existing table, so columns added
-- after this migration first ran need their own ALTER. Keep adding them here.
ALTER TABLE tooling ADD COLUMN IF NOT EXISTS feed_pattern    TEXT;
ALTER TABLE tooling ADD COLUMN IF NOT EXISTS feed_count      INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tooling ADD COLUMN IF NOT EXISTS feed_checked_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_tooling_watched ON tooling (watched) WHERE watched = TRUE;
CREATE INDEX IF NOT EXISTS idx_tooling_source  ON tooling (source);
CREATE INDEX IF NOT EXISTS idx_tooling_kind    ON tooling (kind);

-- Tool -> actor. Name-keyed like actor_cves, and for the same reason: the
-- confidence column is load-bearing. 'attributed' means MITRE cites the
-- pairing. 'co-mention' means the two names appeared in one feed item, which
-- is a lead and not attribution. Never collapse the two.
CREATE TABLE IF NOT EXISTS tooling_actors (
    id            SERIAL PRIMARY KEY,
    tool_name     TEXT NOT NULL,
    actor_name    TEXT NOT NULL,
    confidence    TEXT NOT NULL DEFAULT 'attributed',
    source        TEXT NOT NULL,
    evidence_type TEXT,
    evidence_ref  TEXT,
    reference_url TEXT,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tool_name, actor_name, source, evidence_ref)
);

CREATE INDEX IF NOT EXISTS idx_tooling_actors_tool  ON tooling_actors (tool_name);
CREATE INDEX IF NOT EXISTS idx_tooling_actors_actor ON tooling_actors (actor_name);

-- Tool -> ATT&CK technique. Same shape as actor_techniques, keyed on the
-- software object's STIX id, so only ATT&CK-sourced rows can populate it.
CREATE TABLE IF NOT EXISTS tooling_techniques (
    id              SERIAL PRIMARY KEY,
    tool_stix_id    TEXT NOT NULL,
    technique_id    VARCHAR(20) NOT NULL,
    relationship_id TEXT,
    UNIQUE (tool_stix_id, technique_id)
);

CREATE INDEX IF NOT EXISTS idx_tt_tool ON tooling_techniques (tool_stix_id);
CREATE INDEX IF NOT EXISTS idx_tt_tech ON tooling_techniques (technique_id);

-- Keep updated_at fresh on UPDATE (same helper shape as cve_remediation).
CREATE OR REPLACE FUNCTION tooling_touch()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS tooling_touch_trg ON tooling;
CREATE TRIGGER tooling_touch_trg
    BEFORE UPDATE ON tooling
    FOR EACH ROW EXECUTE FUNCTION tooling_touch();
