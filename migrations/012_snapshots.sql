-- Daily snapshots of platform-wide metrics, for trend visualization.
-- One row per UTC date; metrics is JSONB so adding new metrics never
-- requires a migration.

CREATE TABLE IF NOT EXISTS cti_snapshots (
    snapshot_date DATE PRIMARY KEY,
    captured_at   TIMESTAMPTZ DEFAULT NOW(),
    metrics       JSONB NOT NULL
);
