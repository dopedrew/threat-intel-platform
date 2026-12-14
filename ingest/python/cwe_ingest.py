#!/usr/bin/env python3
"""
MITRE CWE ingestor — populates the cwe lookup table and back-fills
cwe_ids on every CVE in the vulnerabilities table.

Steps:
  1. Pull cwec_latest.xml.zip from cwe.mitre.org, parse Weakness elements
     into the cwe table.
  2. UPDATE vulnerabilities SET cwe_ids = … extracted from
     vulnerabilities.raw->'cve'->'weaknesses'[*].description[*].value.

Cron: weekly (CWE corpus barely changes between releases).
"""
from __future__ import annotations

import io
import json
import re
import sys
import time
import urllib.request
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import psycopg2
import psycopg2.extras

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _db import db_params  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))

CWE_ZIP = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"

CWE_NS = {"c": "http://cwe.mitre.org/cwe-7"}


def _db_params() -> dict:
    return db_params()


# ── CWE catalog ─────────────────────────────────────────────────────────────
def _download_zip() -> bytes:
    """Fetch the CWE catalog zip.

    cwe.mitre.org is a plain static host (no Cloudflare/JS challenge), so a
    direct HTTP GET is fast and deterministic (~0.6s). The previous
    scrapling/headless-browser fetcher hung under cron's minimal environment
    and tripped the 240s wrapper timeout every week. Scrapling is kept only as
    a last-resort fallback.
    """
    headers = {"User-Agent": "threat-intel-platform/1.0", "Accept-Encoding": "identity"}
    try:
        req = urllib.request.Request(CWE_ZIP, headers=headers)
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    except Exception as e:
        print(f"[cwe] direct fetch failed ({e}); falling back to scrapling",
              flush=True)
        from scrapling_fetch import smart_get_bytes
        return smart_get_bytes(CWE_ZIP, timeout=60, headers=headers)


def fetch_cwe_catalog() -> list[tuple]:
    print("[cwe] fetching CWE catalog", flush=True)
    body = _download_zip()
    print(f"[cwe] downloaded {len(body):,} bytes", flush=True)
    rows: list[tuple] = []
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        # The zip contains one xml file
        xml_name = next((n for n in zf.namelist() if n.endswith(".xml")), None)
        if not xml_name:
            raise RuntimeError("no XML in CWE zip")
        with zf.open(xml_name) as f:
            tree = ET.parse(f)
    root = tree.getroot()
    # Detect namespace from root tag (avoid hardcoding version)
    m = re.match(r"\{(.+)\}", root.tag)
    ns = {"c": m.group(1)} if m else {}
    weaknesses = root.findall(".//c:Weakness", ns) if ns else root.findall(".//Weakness")
    for w in weaknesses:
        cwe_id = w.get("ID")
        if not cwe_id:
            continue
        name = w.get("Name") or ""
        abstraction = w.get("Abstraction") or ""
        status = w.get("Status") or ""
        desc_el = w.find("c:Description", ns) if ns else w.find("Description")
        desc = (desc_el.text or "").strip() if desc_el is not None and desc_el.text else ""
        rows.append((f"CWE-{cwe_id}", name[:500], desc[:4000],
                     abstraction[:32] or None, status[:32] or None))
    print(f"[cwe] parsed {len(rows):,} weaknesses", flush=True)
    return rows


def upsert_cwe(cur, rows: list[tuple]) -> None:
    psycopg2.extras.execute_values(
        cur,
        """INSERT INTO cwe (id, name, description, abstraction, status) VALUES %s
           ON CONFLICT (id) DO UPDATE SET
             name        = EXCLUDED.name,
             description = EXCLUDED.description,
             abstraction = EXCLUDED.abstraction,
             status      = EXCLUDED.status,
             updated_at  = NOW()""",
        rows,
        page_size=500,
    )


# ── Backfill cwe_ids on vulnerabilities ─────────────────────────────────────
CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)


def extract_cwe_ids(raw) -> list[str]:
    """Pull CWE-NNNN strings from NVD-style weaknesses[].description[].value."""
    out: set[str] = set()
    if not isinstance(raw, dict):
        return []
    cve = raw.get("cve") or raw
    weaknesses = cve.get("weaknesses") or []
    for w in weaknesses:
        for d in w.get("description") or []:
            v = (d.get("value") or "").strip().upper()
            if CWE_RE.match(v):
                out.add(v)
    return sorted(out)


def backfill_cwe_ids(cur) -> int:
    """Set vulnerabilities.cwe_ids from CWE data in the raw column.

    Two feeds store weaknesses in different shapes and both must be read:

    * **NVD**   -> raw.cve.weaknesses[].description[].value  (nested objects)
    * **CISA KEV** -> raw.cwes[]                             (flat string array)

    Only the NVD shape was handled before, so KEV-sourced rows never got
    cwe_ids even though the data was sitting in raw.cwes -- which starved the
    CWE->ATT&CK technique inference in kev_attack_enrichment_job.py on exactly
    the CVEs that matter most.
    """
    # Server-side: extract via SQL using JSONB paths. Faster than a Python
    # round-trip for ~90k rows.
    cur.execute(r"""
        UPDATE vulnerabilities AS v SET cwe_ids = sub.cwes
        FROM (
          SELECT cve_id, ARRAY_AGG(DISTINCT val ORDER BY val) AS cwes
          FROM (
            -- NVD shape: nested weaknesses[].description[].value
            SELECT v.cve_id, UPPER(BTRIM(d->>'value')) AS val
            FROM vulnerabilities v,
                 LATERAL jsonb_array_elements(
                   COALESCE(v.raw->'cve'->'weaknesses', v.raw->'weaknesses', '[]'::jsonb)
                 ) w,
                 LATERAL jsonb_array_elements(COALESCE(w->'description','[]'::jsonb)) d
            WHERE v.raw IS NOT NULL

            UNION ALL

            -- CISA KEV shape: flat array of CWE strings
            SELECT v.cve_id, UPPER(BTRIM(e)) AS val
            FROM vulnerabilities v,
                 LATERAL jsonb_array_elements_text(
                   CASE WHEN jsonb_typeof(v.raw->'cwes') = 'array'
                        THEN v.raw->'cwes' ELSE '[]'::jsonb END
                 ) e
            WHERE v.raw IS NOT NULL
          ) x
          WHERE val ~ '^CWE-[0-9]+$'
          GROUP BY cve_id
        ) AS sub
        WHERE v.cve_id = sub.cve_id
          AND COALESCE(v.cwe_ids, ARRAY[]::text[]) <> sub.cwes
    """)
    return cur.rowcount


def main() -> int:
    started_at = datetime.now(timezone.utc)
    started = time.time()
    catalog = fetch_cwe_catalog()
    if not catalog:
        return 1
    conn = psycopg2.connect(**_db_params())
    cur = conn.cursor()
    try:
        upsert_cwe(cur, catalog)
        conn.commit()
        print(f"[cwe] upserted {len(catalog)} CWE entries", flush=True)
        n = backfill_cwe_ids(cur)
        conn.commit()
        print(f"[cwe] backfilled cwe_ids on {n:,} vulnerabilities ({time.time()-started:.1f}s)", flush=True)
        cur.execute(
            """INSERT INTO feed_runs (source, started_at, finished_at, status, new_rows, fetched_rows, error)
               VALUES (%s, %s, NOW(), 'success', %s, %s, NULL)""",
            ("MITRE CWE", started_at, n, len(catalog)),
        )
        conn.commit()
        return 0
    except Exception as e:
        conn.rollback()
        cur.execute(
            """INSERT INTO feed_runs (source, started_at, finished_at, status, new_rows, fetched_rows, error)
               VALUES (%s, %s, NOW(), 'error', 0, 0, %s)""",
            ("MITRE CWE", started_at, str(e)[:500]),
        )
        conn.commit()
        print(f"[cwe] FATAL: {e}", flush=True)
        return 1
    finally:
        cur.close()
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
