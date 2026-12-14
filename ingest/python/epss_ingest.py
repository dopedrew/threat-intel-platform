#!/usr/bin/env python3
"""
EPSS daily ingest — pulls FIRST.org EPSS scores and updates
vulnerabilities.epss_score / epss_percentile / epss_updated.

EPSS is the Exploit Prediction Scoring System: a daily 0-1 probability
that a CVE will be exploited in the next 30 days. Lets the dashboard
sort by exploitation probability instead of just CVSS.

Source: https://epss.cyentia.com/epss_scores-current.csv.gz (free, no key).
Cron: daily 03:00.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import psycopg2
import psycopg2.extras

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scrapling_fetch import smart_get_bytes  # noqa: E402
from _db import db_params  # noqa: E402

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


def _db_params() -> dict:
    return db_params()


def fetch_csv() -> list[tuple[str, float, float]]:
    """Returns (cve, epss, percentile) tuples."""
    body = smart_get_bytes(EPSS_URL, timeout=60,
                           headers={"User-Agent": "threat-intel-platform/1.0",
                                    "Accept-Encoding": "identity"})
    if not body:
        raise RuntimeError("EPSS fetch returned no body")
    raw = gzip.decompress(body).decode("utf-8")
    rows: list[tuple[str, float, float]] = []
    reader = csv.reader(io.StringIO(raw))
    for line in reader:
        if not line or line[0].startswith("#"):
            continue
        # Skip header
        if line[0].lower() == "cve":
            continue
        if len(line) < 3:
            continue
        try:
            cve = line[0].strip().upper()
            score = float(line[1])
            pct   = float(line[2])
            if not cve.startswith("CVE-"):
                continue
            rows.append((cve, score, pct))
        except (ValueError, IndexError):
            continue
    return rows


def main() -> int:
    started = time.time()
    print(f"[epss] fetching {EPSS_URL}", flush=True)
    rows = fetch_csv()
    print(f"[epss] parsed {len(rows):,} CVE scores", flush=True)
    if not rows:
        return 1

    conn = psycopg2.connect(**_db_params())
    cur = conn.cursor()
    started_at = datetime.now(timezone.utc)
    try:
        # Single-pass via temp table so cur.rowcount is the real total.
        # EPSS publishes ~290k CVEs; we track ~88k — only those overlap.
        cur.execute("""
            CREATE TEMP TABLE epss_stage (
                cve  TEXT PRIMARY KEY,
                score NUMERIC(7,6),
                pct   NUMERIC(7,6)
            ) ON COMMIT DROP
        """)
        psycopg2.extras.execute_values(
            cur,
            "INSERT INTO epss_stage (cve, score, pct) VALUES %s ON CONFLICT (cve) DO NOTHING",
            rows,
            page_size=5000,
        )
        cur.execute("""
            UPDATE vulnerabilities AS v SET
                epss_score      = s.score,
                epss_percentile = s.pct,
                epss_updated    = NOW()
            FROM epss_stage AS s
            WHERE v.cve_id = s.cve
        """)
        updated = cur.rowcount
        conn.commit()
        # Log to feed_runs so the health endpoint sees this enricher
        cur.execute(
            """
            INSERT INTO feed_runs (source, started_at, finished_at, status, new_rows, fetched_rows, error)
            VALUES (%s, %s, NOW(), %s, %s, %s, NULL)
            """,
            ("EPSS", started_at, "success", updated, len(rows)),
        )
        conn.commit()
        print(f"[epss] updated {updated:,} rows in {time.time() - started:.1f}s", flush=True)
        return 0
    except Exception as e:
        conn.rollback()
        cur.execute(
            """
            INSERT INTO feed_runs (source, started_at, finished_at, status, new_rows, fetched_rows, error)
            VALUES (%s, %s, NOW(), %s, 0, %s, %s)
            """,
            ("EPSS", started_at, "error", len(rows), str(e)[:500]),
        )
        conn.commit()
        print(f"[epss] FATAL: {e}", flush=True)
        return 1
    finally:
        cur.close()
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
