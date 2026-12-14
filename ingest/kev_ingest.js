#!/usr/bin/env node
/**
 * KEV Ingest — fetches CISA Known Exploited Vulnerabilities and upserts
 * into the `vulnerabilities` table.
 *
 * Populates BOTH the canonical app columns (vendor, product, published_at,
 * added_to_kev) and the KEV-native columns (vendor_project, date_added,
 * etc.) so downstream API queries and enrichment scripts both work without
 * a separate copy step.
 *
 * Usage: node ingest/kev_ingest.js
 */

require('dotenv').config({ path: __dirname + '/../server/.env' });
const { Pool } = require('pg');

const KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

const pool = new Pool({
  host: process.env.DB_HOST,
  port: parseInt(process.env.DB_PORT || '5432'),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
});

for (const k of ['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASSWORD']) {
  if (!process.env[k]) {
    console.error(`[kev_ingest] missing required env: ${k}`);
    process.exit(2);
  }
}

function severityFromCvss(cvss) {
  if (cvss == null) return null;
  const s = parseFloat(cvss);
  if (s >= 9.0) return 'CRITICAL';
  if (s >= 7.0) return 'HIGH';
  if (s >= 4.0) return 'MEDIUM';
  if (s >= 0.1) return 'LOW';
  return null;
}

function fetchKEV() {
  const https = require('https');
  return new Promise((resolve, reject) => {
    https
      .get(KEV_URL, (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          try { resolve(JSON.parse(data)); }
          catch (e) { reject(new Error('parse: ' + e.message)); }
        });
      })
      .on('error', reject);
  });
}

async function run() {
  console.log('[kev_ingest] fetching KEV catalog');
  const payload = await fetchKEV();
  const vulns = payload.vulnerabilities || [];
  console.log(`[kev_ingest] fetched ${vulns.length} entries`);

  const client = await pool.connect();
  let upserted = 0;
  try {
    for (const v of vulns) {
      const cvssScore = v.cvssV3BaseScore || v.cvssV2BaseScore || null;
      const severity = (v.cvssV3Severity || severityFromCvss(cvssScore) || '').toUpperCase() || null;
      const dateAdded = v.dateAdded || null;
      const description = v.shortDescription || v.vulnerabilityName || null;

      await client.query(
        `INSERT INTO vulnerabilities (
            cve_id, vendor, product, description, severity, cvss_score,
            exploited, kev, published_at, added_to_kev, source,
            vendor_project, date_added, due_date, ransomware_use,
            short_desc, required_action, updated_at
         ) VALUES (
            $1, $2, $3, $4, $5, $6,
            true, true,
            CASE WHEN $7::text IS NULL THEN NULL ELSE ($7::date)::timestamptz END,
            CASE WHEN $7::text IS NULL THEN NULL ELSE ($7::date)::timestamptz END,
            'CISA KEV',
            $2, $7::date, $8::date, $9, $4, $10, NOW()
         )
         ON CONFLICT (cve_id) DO UPDATE SET
            vendor          = COALESCE(EXCLUDED.vendor, vulnerabilities.vendor),
            product         = COALESCE(EXCLUDED.product, vulnerabilities.product),
            description     = COALESCE(EXCLUDED.description, vulnerabilities.description),
            severity        = COALESCE(EXCLUDED.severity, vulnerabilities.severity),
            cvss_score      = COALESCE(EXCLUDED.cvss_score, vulnerabilities.cvss_score),
            exploited       = true,
            kev             = true,
            added_to_kev    = COALESCE(EXCLUDED.added_to_kev, vulnerabilities.added_to_kev),
            published_at    = COALESCE(vulnerabilities.published_at, EXCLUDED.published_at),
            source          = COALESCE(vulnerabilities.source, EXCLUDED.source),
            vendor_project  = COALESCE(EXCLUDED.vendor_project, vulnerabilities.vendor_project),
            date_added      = COALESCE(EXCLUDED.date_added, vulnerabilities.date_added),
            due_date        = COALESCE(EXCLUDED.due_date, vulnerabilities.due_date),
            ransomware_use  = COALESCE(EXCLUDED.ransomware_use, vulnerabilities.ransomware_use),
            short_desc      = COALESCE(EXCLUDED.short_desc, vulnerabilities.short_desc),
            required_action = COALESCE(EXCLUDED.required_action, vulnerabilities.required_action),
            updated_at      = NOW()`,
        [
          v.cveID,
          v.vendorProject || null,
          v.product || null,
          description,
          severity,
          cvssScore ? parseFloat(cvssScore) : null,
          dateAdded,
          v.dueDate || null,
          v.knownRansomwareCampaignUse || null,
          v.requiredAction || null,
        ]
      );
      upserted++;
    }
    console.log(`[kev_ingest] upserted ${upserted} / ${vulns.length}`);
  } finally {
    client.release();
    await pool.end();
  }
}

run().catch((err) => {
  console.error('[kev_ingest] fatal:', err.message);
  process.exit(1);
});
