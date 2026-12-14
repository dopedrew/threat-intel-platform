-- Store the original YAML text alongside parsed metadata, so the
-- Sigma export endpoint can emit valid YAML bundles without round-tripping
-- through a YAML library in Node.

ALTER TABLE sigma_rules
    ADD COLUMN IF NOT EXISTS raw_yaml TEXT;
