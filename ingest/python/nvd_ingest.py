#!/usr/bin/env python3
"""
NVD ingest — pulls CVEs from the NVD 2.0 API into the vulnerabilities table.

Modes:
  default       — delta: fetch CVEs modified in the last --since hours (4h)
  --bootstrap   — full corpus paginated walk (only when initially backfilling)

Preserves KEV columns: rows with kev=true keep their KEV-sourced fields;
NVD only fills in description/cvss/references/metadata.

Cron (delta): every 4 hours.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import psycopg2
import psycopg2.extras

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scrapling_fetch import smart_get_json  # noqa: E402
from _db import db_params  # noqa: E402

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000  # NVD max


def _db_params() -> dict:
    return db_params()


def _normalize(item: dict) -> dict | None:
    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id:
        return None
    descs = cve.get("descriptions") or []
    description = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
    metrics = cve.get("metrics") or {}
    severity = None
    score    = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            m = metrics[key][0]
            cvss = m.get("cvssData") or {}
            score = cvss.get("baseScore")
            severity = (cvss.get("baseSeverity") or m.get("baseSeverity") or "").upper() or None
            break
    if severity is None and score is not None:
        if score >= 9.0:   severity = "CRITICAL"
        elif score >= 7.0: severity = "HIGH"
        elif score >= 4.0: severity = "MEDIUM"
        elif score >= 0.1: severity = "LOW"
    # Vendor / product from CPE matches (best-effort)
    vendor, product = None, None
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                cpe = m.get("criteria", "")
                parts = cpe.split(":")
                if len(parts) >= 5:
                    vendor  = vendor  or parts[3]
                    product = product or parts[4]
    return {
        "cve_id": cve_id,
        "description": description[:8000],
        "severity": severity,
        "cvss_score": score,
        "published_at": cve.get("published"),
        "vendor": vendor,
        "product": product,
        "raw": item,
    }


def fetch_window(since_hours: int, api_key: str) -> list[dict]:
    """Fetch all CVEs modified in the last N hours (≤120 days)."""
    end   = datetime.now(timezone.utc)
    start = end - timedelta(hours=since_hours)
    headers = {"User-Agent": "threat-intel-platform/1.0"}
    if api_key:
        headers["apiKey"] = api_key

    rows: list[dict] = []
    start_index = 0
    while True:
        params = (
            f"?lastModStartDate={start.strftime('%Y-%m-%dT%H:%M:%S.000')}"
            f"&lastModEndDate={end.strftime('%Y-%m-%dT%H:%M:%S.000')}"
            f"&resultsPerPage={PAGE_SIZE}&startIndex={start_index}"
        )
        # NVD serves intermittent 503s under load: three attempts over ~6s was
        # not enough to ride one out, so a daily job died on a JSONDecodeError
        # for an upstream wobble. Five attempts with a 5s base spans ~75s,
        # which covers the blips observed on 2026-11-16 (1 of 3 manual probes
        # succeeded). Raised at this call site rather than in smart_get_json,
        # which many other tools share.
        data = smart_get_json(NVD_URL + params, timeout=60, headers=headers,
                              retries=5, backoff=5.0) or {}
        items = data.get("vulnerabilities") or []
        for it in items:
            n = _normalize(it)
            if n: rows.append(n)
        total = int(data.get("totalResults", 0))
        start_index += len(items)
        if not items or start_index >= total:
            break
        # NVD asks for >= 6s between calls without key, faster with key.
        time.sleep(0.6 if api_key else 6.5)
    return rows


def fetch_bootstrap(api_key: str) -> list[dict]:
    """Walk the entire corpus by 30-day windows back to 1999."""
    end = datetime.now(timezone.utc)
    out: list[dict] = []
    while end.year >= 1999:
        start = end - timedelta(days=30)
        if start.year < 1999:
            start = datetime(1999, 1, 1, tzinfo=timezone.utc)
        print(f"[nvd] window {start.date()} → {end.date()}", flush=True)
        out += fetch_window(int((end - start).total_seconds() // 3600), api_key)
        end = start
        if start.year < 1999:
            break
    return out


def upsert(cur, rows: list[dict]) -> int:
    if not rows:
        return 0
    # Stage into a temp table first so cur.rowcount on the final UPSERT is
    # the real count (psycopg2.execute_values batches multiple statements
    # and only reports the last batch's rowcount).
    cur.execute("""
        CREATE TEMP TABLE nvd_stage (
            cve_id TEXT PRIMARY KEY,
            vendor TEXT, product TEXT, description TEXT,
            severity TEXT, cvss_score NUMERIC(4,1),
            published_at TIMESTAMPTZ, raw JSONB
        ) ON COMMIT DROP
    """)
    psycopg2.extras.execute_values(
        cur,
        """INSERT INTO nvd_stage (cve_id, vendor, product, description,
                                  severity, cvss_score, published_at, raw)
           VALUES %s ON CONFLICT (cve_id) DO NOTHING""",
        [(r["cve_id"], r["vendor"], r["product"], r["description"],
          r["severity"], r["cvss_score"], r["published_at"],
          json.dumps(r["raw"])) for r in rows],
        page_size=1000,
    )
    cur.execute("""
        INSERT INTO vulnerabilities (cve_id, vendor, product, description,
                                     severity, cvss_score, published_at, source, raw)
        SELECT cve_id, vendor, product, description, severity, cvss_score,
               published_at, 'NVD', raw FROM nvd_stage
        ON CONFLICT (cve_id) DO UPDATE SET
            vendor       = COALESCE(vulnerabilities.vendor,       EXCLUDED.vendor),
            product      = COALESCE(vulnerabilities.product,      EXCLUDED.product),
            description  = COALESCE(NULLIF(EXCLUDED.description, ''), vulnerabilities.description),
            severity     = COALESCE(EXCLUDED.severity,     vulnerabilities.severity),
            cvss_score   = COALESCE(EXCLUDED.cvss_score,   vulnerabilities.cvss_score),
            published_at = COALESCE(vulnerabilities.published_at, EXCLUDED.published_at),
            source       = COALESCE(vulnerabilities.source, 'NVD'),
            raw          = COALESCE(vulnerabilities.raw, EXCLUDED.raw),
            updated_at   = NOW()
    """)
    return cur.rowcount


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", type=int, default=4, help="hours of modified-window for delta mode")
    ap.add_argument("--bootstrap", action="store_true", help="walk entire NVD corpus")
    args = ap.parse_args()

    api_key = os.environ.get("NVD_API_KEY", "")
    if not api_key:
        print("[nvd] WARNING: no api key — rate limited to 5/30s", flush=True)

    started_at = datetime.now(timezone.utc)
    started = time.time()
    print(f"[nvd] {'bootstrap' if args.bootstrap else f'delta last {args.since}h'}", flush=True)
    rows = fetch_bootstrap(api_key) if args.bootstrap else fetch_window(args.since, api_key)
    print(f"[nvd] fetched {len(rows):,} CVE entries", flush=True)

    conn = psycopg2.connect(**_db_params())
    cur = conn.cursor()
    try:
        upserted = upsert(cur, rows)
        conn.commit()
        cur.execute(
            """INSERT INTO feed_runs (source, started_at, finished_at, status, new_rows, fetched_rows, error)
               VALUES (%s, %s, NOW(), 'success', %s, %s, NULL)""",
            ("NVD", started_at, upserted, len(rows)),
        )
        conn.commit()
        print(f"[nvd] upserted {upserted:,} in {time.time() - started:.1f}s", flush=True)
        return 0
    except Exception as e:
        conn.rollback()
        cur.execute(
            """INSERT INTO feed_runs (source, started_at, finished_at, status, new_rows, fetched_rows, error)
               VALUES (%s, %s, NOW(), 'error', 0, %s, %s)""",
            ("NVD", started_at, len(rows), str(e)[:500]),
        )
        conn.commit()
        print(f"[nvd] FATAL: {e}", flush=True)
        return 1
    finally:
        cur.close()
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
