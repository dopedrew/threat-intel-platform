-- TLP (Traffic Light Protocol) labels on intel feed items.
-- Default CLEAR — current intel is from public feeds. RED/AMBER/GREEN
-- can be set on items added manually that warrant restricted sharing.

ALTER TABLE intel_feed
    ADD COLUMN IF NOT EXISTS tlp TEXT NOT NULL DEFAULT 'CLEAR'
    CHECK (tlp IN ('CLEAR','GREEN','AMBER','AMBER+STRICT','RED'));

CREATE INDEX IF NOT EXISTS idx_intel_feed_tlp ON intel_feed (tlp);
