-- Tags and free-form notes on any entity (CVE, actor, asset, IOC).
-- entity_id is text so it works across heterogeneous primary keys
-- (CVE-2024-1234, integer ids stringified, intel_feed.ref_id).

CREATE TABLE IF NOT EXISTS entity_tags (
    id           SERIAL PRIMARY KEY,
    entity_kind  TEXT NOT NULL,   -- cve | actor | asset | ioc
    entity_id    TEXT NOT NULL,
    tag          TEXT NOT NULL,
    added_by     TEXT,
    added_at     TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE (entity_kind, entity_id, tag)
);

CREATE TABLE IF NOT EXISTS entity_notes (
    id           SERIAL PRIMARY KEY,
    entity_kind  TEXT NOT NULL,
    entity_id    TEXT NOT NULL,
    note         TEXT NOT NULL,
    added_by     TEXT,
    added_at     TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_entity_tags_lookup  ON entity_tags  (entity_kind, entity_id);
CREATE INDEX IF NOT EXISTS idx_entity_notes_lookup ON entity_notes (entity_kind, entity_id);
