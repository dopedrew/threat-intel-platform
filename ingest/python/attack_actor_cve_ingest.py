#!/usr/bin/env python3
"""
attack_actor_cve_ingest.py — real CVE → threat-actor attribution from MITRE ATT&CK.

WHY THIS EXISTS
---------------
`vulnerabilities.linked_actors` (written by kev_attack_enrichment_job.py) is an
*inference*, not attribution. It walks CVE -> ATT&CK technique -> every actor who
has ever used that technique, so a typical CVE ends up tagged with 22-64 actors and
Volt Typhoon alone lands on ~91% of them. That is useful as a "who plausibly could"
signal and useless as a "who actually did" one.

This tool populates a SEPARATE table, `actor_cves`, holding only pairs MITRE itself
cites: a CVE named on an intrusion-set/campaign object, or on a relationship that
touches one. Coverage is small (hundreds of pairs, not tens of thousands) but every
row is sourced and carries the STIX object + citation URL it came from.

Keep the two apart. Never merge this into linked_actors.

Usage:
    python3 attack_actor_cve_ingest.py [--dry-run] [--bundle PATH] [--stats]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _db import db_params  # noqa: E402

import psycopg2  # noqa: E402
from psycopg2.extras import execute_values  # noqa: E402

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
CACHE = Path(__file__).parent / "data" / "enterprise-attack.json"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
ACTOR_TYPES = ("intrusion-set", "campaign")
SOURCE = "mitre-attack"

DDL = """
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
"""


def fetch_bundle(path: Path | None) -> dict:
    if path:
        print(f"[attack] reading bundle from {path}", flush=True)
        return json.loads(Path(path).read_text())
    print("[attack] downloading ATT&CK enterprise bundle", flush=True)
    req = urllib.request.Request(
        ATTACK_URL, headers={"User-Agent": "threat-intel-platform/1.0"}
    )
    with urllib.request.urlopen(req, timeout=180) as r:
        body = r.read()
    print(f"[attack] downloaded {len(body):,} bytes", flush=True)
    try:
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_bytes(body)
    except OSError as e:          # a read-only mount is not a reason to fail the run
        print(f"[attack] could not cache the bundle ({e}); continuing", flush=True)
    return json.loads(body)


def first_url(obj: dict) -> str | None:
    """Best citation URL on a STIX object, preferring non-ATT&CK sources."""
    refs = obj.get("external_references") or []
    for r in refs:
        if r.get("url") and r.get("source_name") != "mitre-attack":
            return r["url"]
    for r in refs:
        if r.get("url"):
            return r["url"]
    return None


def extract_pairs(bundle: dict) -> list[dict]:
    """Yield attribution rows for every CVE MITRE cites against an actor."""
    objs = bundle["objects"]
    byid = {o["id"]: o for o in objs}
    rows: dict[tuple, dict] = {}

    def add(actor: dict, cve: str, ev_type: str, ev_ref: str, url: str | None):
        cve = cve.upper()
        key = (cve, actor.get("name"), SOURCE, ev_ref)
        if key in rows:
            return
        rows[key] = {
            "cve_id": cve,
            "actor_name": actor.get("name"),
            "actor_stix_id": actor.get("id"),
            "source": SOURCE,
            "evidence_type": ev_type,
            "evidence_ref": ev_ref,
            "reference_url": url,
        }

    # 1. CVEs named directly on an intrusion-set / campaign object
    for o in objs:
        if o.get("type") not in ACTOR_TYPES or o.get("revoked"):
            continue
        for cve in set(CVE_RE.findall(json.dumps(o))):
            add(o, cve, o["type"], o["id"], first_url(o))

    # 2. CVEs named on a relationship with an actor on either end.
    #    These are the richer source -- e.g. "APT28 used CVE-2017-0263 to ..."
    for o in objs:
        if o.get("type") != "relationship" or o.get("revoked"):
            continue
        cves = set(CVE_RE.findall(json.dumps(o)))
        if not cves:
            continue
        for end in ("source_ref", "target_ref"):
            actor = byid.get(o.get(end, ""))
            if not actor or actor.get("type") not in ACTOR_TYPES:
                continue
            if actor.get("revoked"):
                continue
            for cve in cves:
                add(actor, cve, f"relationship:{o.get('relationship_type')}",
                    o["id"], first_url(o))

    return list(rows.values())


def resolve_against_registry(cur, rows: list[dict]) -> tuple[int, int]:
    """Attach threat_actors.id-style provenance by matching name OR alias.

    ATT&CK names are the canonical ones, but the local registry may hold an
    alias as its primary name, so match both ways before calling it unknown.
    """
    cur.execute("SELECT name, aliases FROM threat_actors")
    lookup: dict[str, str] = {}
    for name, aliases in cur.fetchall():
        lookup[name.lower()] = name
        for a in aliases or []:
            lookup.setdefault(a.lower(), name)
    matched = 0
    for r in rows:
        canon = lookup.get((r["actor_name"] or "").lower())
        if canon:
            matched += 1
            r["actor_name"] = canon
    return matched, len(rows) - matched


def upsert(cur, rows: list[dict]) -> int:
    execute_values(
        cur,
        """INSERT INTO actor_cves
             (cve_id, actor_name, actor_stix_id, source,
              evidence_type, evidence_ref, reference_url)
           VALUES %s
           ON CONFLICT (cve_id, actor_name, source, evidence_ref) DO UPDATE
             SET reference_url = EXCLUDED.reference_url,
                 evidence_type = EXCLUDED.evidence_type,
                 actor_stix_id = EXCLUDED.actor_stix_id,
                 updated_at    = NOW()""",
        [(r["cve_id"], r["actor_name"], r["actor_stix_id"], r["source"],
          r["evidence_type"], r["evidence_ref"], r["reference_url"])
         for r in rows],
    )
    return cur.rowcount


def print_stats(cur) -> None:
    cur.execute("SELECT COUNT(*) FROM actor_cves")
    total = cur.fetchone()[0]
    cur.execute("SELECT COUNT(DISTINCT cve_id), COUNT(DISTINCT actor_name) FROM actor_cves")
    ncve, nact = cur.fetchone()
    cur.execute("""SELECT COUNT(*) FROM actor_cves a
                   JOIN vulnerabilities v ON v.cve_id = a.cve_id AND v.kev IS TRUE""")
    kev = cur.fetchone()[0]
    print(f"\n  attributed pairs : {total:,}")
    print(f"  distinct CVEs    : {ncve:,}   (KEV-joined rows: {kev:,})")
    print(f"  distinct actors  : {nact:,}")
    cur.execute("""SELECT actor_name, COUNT(DISTINCT cve_id) c FROM actor_cves
                   GROUP BY 1 ORDER BY c DESC LIMIT 8""")
    print("  top actors by attributed CVEs:")
    for n, c in cur.fetchall():
        print(f"     {n:<26} {c}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="Extract and report, no DB writes")
    ap.add_argument("--bundle", default=None, help="Use a local STIX bundle instead of downloading")
    ap.add_argument("--stats", action="store_true", help="Only print current table stats")
    args = ap.parse_args()

    conn = psycopg2.connect(**db_params())
    cur = conn.cursor()

    if args.stats:
        print_stats(cur)
        return 0

    bundle = fetch_bundle(args.bundle)
    rows = extract_pairs(bundle)
    print(f"[attack] extracted {len(rows):,} (actor, CVE) attribution rows")

    if not rows:
        print("[attack] nothing extracted — refusing to touch the table")
        return 1

    cur.execute("SELECT 1")  # ensure connection is live before DDL
    if not args.dry_run:
        cur.execute(DDL)

    matched, unknown = resolve_against_registry(cur, rows)
    print(f"[attack] actor names resolved against threat_actors: "
          f"{matched:,} matched, {unknown:,} not in local registry")

    if args.dry_run:
        conn.rollback()
        print("\n[attack] DRY RUN — no writes. Sample:")
        for r in rows[:8]:
            print(f"   {r['cve_id']:<16} {r['actor_name']:<24} "
                  f"{r['evidence_type']}")
        return 0

    n = upsert(cur, rows)
    conn.commit()
    print(f"[attack] upserted {n:,} rows at "
          f"{datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    print_stats(cur)
    return 0


if __name__ == "__main__":
    sys.exit(main())
