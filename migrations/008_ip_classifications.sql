-- Generalize IP-classification storage to support multiple sources
-- (AbuseIPDB, GreyNoise, etc.) with a single shape.
-- Drops the GreyNoise-only table (was empty — never activated) and
-- replaces it with ip_classifications keyed on (source, ip).

DROP TABLE IF EXISTS greynoise_classifications;

CREATE TABLE IF NOT EXISTS ip_classifications (
    source         TEXT NOT NULL,           -- 'abuseipdb' | 'greynoise'
    ip             TEXT NOT NULL,
    classification TEXT,                    -- malicious | suspicious | benign | unknown
    score          INTEGER,                 -- 0-100 (abuseipdb confidence; null for greynoise)
    noise          BOOLEAN,                 -- greynoise: scanner/noise indicator
    riot           BOOLEAN,                 -- greynoise: known-good service
    name           TEXT,                    -- greynoise: 'Censys' / 'Mirai' etc.
    country_code   TEXT,                    -- abuseipdb
    isp            TEXT,                    -- abuseipdb
    total_reports  INTEGER,                 -- abuseipdb: # of community reports
    link           TEXT,
    last_seen      TIMESTAMPTZ,
    fetched_at     TIMESTAMPTZ DEFAULT NOW(),
    raw            JSONB,
    PRIMARY KEY (source, ip)
);

CREATE INDEX IF NOT EXISTS idx_ipc_classification ON ip_classifications (classification);
CREATE INDEX IF NOT EXISTS idx_ipc_score          ON ip_classifications (score DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS idx_ipc_fetched_at     ON ip_classifications (fetched_at);
CREATE INDEX IF NOT EXISTS idx_ipc_ip             ON ip_classifications (ip);
