-- Sigma detection rules (github.com/SigmaHQ/sigma) cross-referenced with
-- mitre_techniques via the rule's `attack.tNNNN[.NNN]` tags.

CREATE TABLE IF NOT EXISTS sigma_rules (
    id            UUID PRIMARY KEY,
    title         TEXT NOT NULL,
    description   TEXT,
    status        TEXT,            -- experimental | test | stable | deprecated
    level         TEXT,            -- informational | low | medium | high | critical
    author        TEXT,
    file_path     TEXT,
    tags          TEXT[],
    refs          JSONB DEFAULT '[]'::jsonb,
    raw           JSONB,
    created_at    TIMESTAMPTZ DEFAULT NOW(),
    updated_at    TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sigma_rule_techniques (
    rule_id      UUID NOT NULL REFERENCES sigma_rules(id) ON DELETE CASCADE,
    technique_id VARCHAR(20) NOT NULL,
    PRIMARY KEY (rule_id, technique_id)
);

CREATE INDEX IF NOT EXISTS idx_srt_technique ON sigma_rule_techniques (technique_id);
CREATE INDEX IF NOT EXISTS idx_sigma_rules_level ON sigma_rules (level);
