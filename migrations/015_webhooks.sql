-- Outgoing webhooks. Workers post HMAC-SHA256-signed JSON to each enabled
-- webhook whose event_types include the firing event.

CREATE TABLE IF NOT EXISTS webhooks (
    id            SERIAL PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    url           TEXT NOT NULL,
    secret        TEXT,                                        -- HMAC-SHA256 signing key (optional)
    event_types   TEXT[] NOT NULL,                             -- {'priority_alert','hunt_match','exposure','incident_created'}
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ DEFAULT NOW(),
    last_fired_at TIMESTAMPTZ,
    last_status   INTEGER,
    last_error    TEXT,
    fire_count    INTEGER DEFAULT 0,
    notes         TEXT
);
