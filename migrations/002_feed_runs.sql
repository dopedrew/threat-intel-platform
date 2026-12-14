-- Tracks every ingest run for /api/feed/health staleness reporting.
-- Without this, freshness was derived from MAX(occurred_at) on intel_feed,
-- which only advances when a feed publishes NEW IOCs. Slow-moving feeds like
-- Spamhaus DROP and SSLBL would appear "stale" even when fetched successfully.

CREATE TABLE IF NOT EXISTS feed_runs (
    id            BIGSERIAL PRIMARY KEY,
    source        TEXT NOT NULL,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at   TIMESTAMPTZ,
    status        TEXT,                -- 'success' | 'error' | 'partial'
    new_rows      INTEGER DEFAULT 0,
    fetched_rows  INTEGER DEFAULT 0,
    error         TEXT
);

CREATE INDEX IF NOT EXISTS idx_feed_runs_source_finished
    ON feed_runs (source, finished_at DESC);
