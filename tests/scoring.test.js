#!/usr/bin/env node
/**
 * Scoring tests — the weights, the candidate filter and both tie-breaks,
 * checked through the API against a seeded database.
 *
 *   psql "$DATABASE_URL" -f migrations/001_init.sql   # and the rest, in order
 *   psql "$DATABASE_URL" -f tests/fixtures/seed.sql
 *   node server/server.js &
 *   TEST_BASE_URL=http://localhost:3010 node --test tests/scoring.test.js
 *
 * It deliberately goes through the HTTP API rather than re-implementing the
 * formula in JavaScript: the score lives in one SQL expression in server.js,
 * and a second copy here could agree with itself while disagreeing with
 * production.
 */
const test = require('node:test');
const assert = require('node:assert/strict');

const BASE = process.env.TEST_BASE_URL || 'http://localhost:3010';
const num = (v) => (v === null || v === undefined ? null : Number(v));

async function get(path) {
  const res = await fetch(BASE + path);
  assert.equal(res.status, 200, `${path} returned ${res.status}`);
  return res.json();
}

// Every weight, read off one row at a time.
const EXPECTED = {
  'CVE-2099-0001': 100,    // KEV 40 + PoC 25 + critical 25 + EPSS 10
  'CVE-2099-0002': 90,     // KEV 40 + PoC 25 + high 15 + EPSS 10
  'CVE-2099-0003': 90,     // KEV 40 + PoC 25 + critical 25 + EPSS 0
  'CVE-2099-0004': 70,     // KEV 40 + critical 25 + EPSS 5
  'CVE-2099-0005': 59.5,   // PoC 25 + critical 25 + EPSS 9.5
  'CVE-2099-0006': 25,     // critical 25, no evidence of exploitation
  'CVE-2099-0007': 25,
  'CVE-2099-0008': 9.9,    // medium severity scores nothing but its EPSS
};

test('each input contributes its documented weight', async () => {
  const { top_by_priority: rows } = await get('/api/vulns/rank-compare?limit=100');
  const byId = Object.fromEntries(rows.map((r) => [r.cve_id, r]));
  for (const [cve, score] of Object.entries(EXPECTED)) {
    assert.ok(byId[cve], `${cve} missing from the ranked set`);
    assert.equal(num(byId[cve].priority_score), score,
      `${cve} should score ${score}`);
  }
});

test('priority order is score desc, then CVSS desc, then cve_id', async () => {
  const { top_by_priority: rows } = await get('/api/vulns/rank-compare?limit=100');
  assert.deepEqual(rows.map((r) => r.cve_id), [
    'CVE-2099-0001',   // 100
    'CVE-2099-0003',   // 90, CVSS 9.0  <- tie with 0002 broken by CVSS
    'CVE-2099-0002',   // 90, CVSS 8.1
    'CVE-2099-0004',   // 70
    'CVE-2099-0005',   // 59.5
    'CVE-2099-0006',   // 25, CVSS 10.0 <- tie with 0007 broken by cve_id
    'CVE-2099-0007',   // 25, CVSS 10.0
    'CVE-2099-0008',   // 9.9
  ]);
});

test('CVSS order is score desc, then published desc, then cve_id', async () => {
  const { top_by_cvss: rows } = await get('/api/vulns/rank-compare?limit=100');
  // 0006 and 0007 both score 10.0; the newer publish date comes first.
  assert.deepEqual(rows.slice(0, 2).map((r) => r.cve_id),
    ['CVE-2099-0007', 'CVE-2099-0006']);
  for (let i = 1; i < rows.length; i++) {
    assert.ok(num(rows[i - 1].cvss_score) >= num(rows[i].cvss_score),
      `CVSS not descending at ${rows[i].cve_id}`);
  }
});

test('the two rankings disagree, which is the point', async () => {
  const { top_by_cvss: byCvss, top_by_priority: byPri } = await get('/api/vulns/rank-compare?limit=100');
  const topCvss = byCvss[0], topPri = byPri[0];
  assert.notEqual(topCvss.cve_id, topPri.cve_id);
  assert.equal(topCvss.kev, false, 'the CVSS leader has no exploitation evidence');
  assert.equal(topPri.kev, true, 'the priority leader is on KEV');
  assert.ok(topPri.cvss_rank > topCvss.cvss_rank);
});

test('the actionable list drops CVEs with no evidence of exploitation', async () => {
  const rows = await get('/api/vulns/priority?limit=100');
  const ids = rows.map((r) => r.cve_id);
  // Critical but no KEV, no PoC and no EPSS: nothing says anyone is using it.
  assert.ok(!ids.includes('CVE-2099-0006'), 'unexploited critical should not qualify');
  // Medium severity never qualifies, however high its EPSS.
  assert.ok(!ids.includes('CVE-2099-0008'), 'medium severity should not qualify');
  assert.ok(ids.includes('CVE-2099-0001'));
  assert.ok(ids.includes('CVE-2099-0005'), 'EPSS above the 90th percentile qualifies');
});
