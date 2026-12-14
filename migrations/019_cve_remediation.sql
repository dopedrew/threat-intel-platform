-- 019_cve_remediation.sql
--
-- Per-CVE remediation playbook: four free-text fields (patching method,
-- compensating controls, detection method, validation method) plus the
-- source references and generation metadata used to produce them.
--
-- Pattern matches 014_annotations.sql (idempotent, no FKs because
-- vulnerabilities.cve_id is the natural key but rows are bulk-upserted
-- by the ingest job and we don't want a remediation row to block a delete).

CREATE TABLE IF NOT EXISTS cve_remediation (
    cve_id                 TEXT PRIMARY KEY,
    patching_method        TEXT,
    compensating_controls  TEXT,
    detection_method       TEXT,
    validation_method      TEXT,
    -- Array of {label, url, kind} objects describing where each field came
    -- from (NVD reference, vendor advisory, KEV row, LLM synthesis).
    sources                JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- Provenance: 'llm', 'nvd', 'hybrid', 'manual'.
    generated_by           TEXT NOT NULL DEFAULT 'hybrid',
    -- Model id (e.g. claude-sonnet-4-6) when generated_by includes 'llm'.
    model                  TEXT,
    -- True once an analyst has explicitly edited or approved the row.
    analyst_reviewed       BOOLEAN NOT NULL DEFAULT FALSE,
    generated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cve_remediation_updated
    ON cve_remediation (updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_cve_remediation_reviewed
    ON cve_remediation (analyst_reviewed)
    WHERE analyst_reviewed = TRUE;

-- Keep updated_at fresh on UPDATE.
CREATE OR REPLACE FUNCTION cve_remediation_touch()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS cve_remediation_touch_trg ON cve_remediation;
CREATE TRIGGER cve_remediation_touch_trg
    BEFORE UPDATE ON cve_remediation
    FOR EACH ROW EXECUTE FUNCTION cve_remediation_touch();
