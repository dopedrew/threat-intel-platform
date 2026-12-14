-- Full-text search across vulnerabilities and intel_feed.
-- Generated tsvector columns + GIN indexes — Postgres maintains the
-- vectors automatically on INSERT/UPDATE; no triggers needed.

ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS search_tsv tsvector
    GENERATED ALWAYS AS (
        setweight(to_tsvector('english', COALESCE(cve_id, '')),     'A') ||
        setweight(to_tsvector('english', COALESCE(vendor, '')),     'B') ||
        setweight(to_tsvector('english', COALESCE(product, '')),    'B') ||
        setweight(to_tsvector('english', COALESCE(description, '')),'C')
    ) STORED;

CREATE INDEX IF NOT EXISTS idx_vuln_search_tsv ON vulnerabilities USING gin (search_tsv);

ALTER TABLE intel_feed
    ADD COLUMN IF NOT EXISTS search_tsv tsvector
    GENERATED ALWAYS AS (
        setweight(to_tsvector('english', COALESCE(title, '')),       'A') ||
        setweight(to_tsvector('english', COALESCE(source, '')),      'B') ||
        setweight(to_tsvector('english', COALESCE(description, '')), 'C')
    ) STORED;

CREATE INDEX IF NOT EXISTS idx_feed_search_tsv ON intel_feed USING gin (search_tsv);
