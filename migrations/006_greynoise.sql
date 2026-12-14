-- GreyNoise community-API enrichment for IPs in intel_feed.
-- "Is this IP mass-scanning the internet vs targeted at me?"

CREATE TABLE IF NOT EXISTS greynoise_classifications (
    ip              TEXT PRIMARY KEY,
    classification  TEXT,              -- benign | malicious | unknown | suspicious
    noise           BOOLEAN,
    riot            BOOLEAN,
    name            TEXT,              -- e.g. 'Censys', 'Shodan', 'Mirai'
    link            TEXT,
    last_seen       TIMESTAMPTZ,
    fetched_at      TIMESTAMPTZ DEFAULT NOW(),
    raw             JSONB
);

CREATE INDEX IF NOT EXISTS idx_gn_classification ON greynoise_classifications (classification);
CREATE INDEX IF NOT EXISTS idx_gn_fetched_at     ON greynoise_classifications (fetched_at);
