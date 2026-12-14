-- Cited CVE -> actor attribution, kept apart from the technique-based inference in
-- vulnerabilities.linked_actors. Every row here is a pairing MITRE itself cites, with
-- the STIX object and citation URL it came from. The inference says "this actor uses a
-- technique this CVE involves" and runs to tens of actors per CVE; this says "someone
-- published that this actor used this CVE". Never merge the two.
CREATE TABLE IF NOT EXISTS actor_cves (
    id            SERIAL PRIMARY KEY,
    cve_id        TEXT NOT NULL,
    actor_name    TEXT NOT NULL,
    actor_stix_id TEXT,
    source        TEXT NOT NULL,
    evidence_type TEXT,
    evidence_ref  TEXT,
    reference_url TEXT,
    confidence    TEXT NOT NULL DEFAULT 'attributed',
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (cve_id, actor_name, source, evidence_ref)
);
CREATE INDEX IF NOT EXISTS idx_actor_cves_cve   ON actor_cves (cve_id);
CREATE INDEX IF NOT EXISTS idx_actor_cves_actor ON actor_cves (actor_name);
