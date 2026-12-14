-- MITRE CWE — weakness type drill-down.
-- cwe_ids on vulnerabilities is extracted from vulnerabilities.raw (NVD's
-- weaknesses[] array). Lookup names live in the cwe table.

CREATE TABLE IF NOT EXISTS cwe (
    id           VARCHAR(20) PRIMARY KEY,           -- 'CWE-79'
    name         TEXT NOT NULL,
    description  TEXT,
    abstraction  TEXT,                              -- Class | Base | Variant | Compound
    status       TEXT,                              -- Stable | Draft | Incomplete | Deprecated
    created_at   TIMESTAMPTZ DEFAULT NOW(),
    updated_at   TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS cwe_ids TEXT[];

CREATE INDEX IF NOT EXISTS idx_vuln_cwe_ids ON vulnerabilities USING gin (cwe_ids);
