#!/usr/bin/env node
/**
 * API smoke tests — contract checks against a live cti-site instance.
 *
 *   TEST_BASE_URL=http://localhost:3010 node tests/smoke.test.js
 *
 * Defaults to http://localhost:3010 (CI overrides TEST_BASE_URL to reach
 * the API directly, since the public host sits behind Authentik).
 * No external dependencies — uses node:test + node:assert + global fetch
 * (Node 20+).
 *
 * For mutating endpoints (POST/PUT/DELETE) set TEST_API_TOKEN; without it,
 * those tests are skipped — the auth gate is itself verified separately.
 */
const test = require('node:test');
const assert = require('node:assert/strict');

const BASE = process.env.TEST_BASE_URL || 'http://localhost:3010';
const TOKEN = process.env.TEST_API_TOKEN || '';
const TIMEOUT_MS = 8000;

async function get(path, opts = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeoutMs || TIMEOUT_MS);
  try {
    const res = await fetch(BASE + path, { ...opts, signal: ctrl.signal });
    const text = await res.text();
    let body = null;
    try { body = text ? JSON.parse(text) : null; } catch { body = text; }
    return { status: res.status, body };
  } finally {
    clearTimeout(t);
  }
}

function assertHas(obj, keys, label) {
  for (const k of keys) {
    assert.ok(Object.prototype.hasOwnProperty.call(obj, k),
      `${label}: missing key '${k}' in ${JSON.stringify(obj).slice(0, 200)}`);
  }
}

// ── Health & overview ────────────────────────────────────────────────────────
test('GET /api/health returns ok', async () => {
  const r = await get('/api/health');
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, true);
});

test('GET /api/stats has expected counts', async () => {
  const r = await get('/api/stats');
  assert.equal(r.status, 200);
  assertHas(r.body, ['total_vulns', 'kev_count', 'critical_count',
                     'poc_count', 'high_epss_count',
                     'total_actors', 'total_feed', 'ioc_today'], 'stats');
  assert.ok(Number(r.body.total_vulns) > 0, 'expected at least 1 vuln');
});

test('GET /api/threat-level computes', async () => {
  const r = await get('/api/threat-level');
  assert.equal(r.status, 200);
  assert.ok(['CRITICAL','HIGH','MODERATE','LOW'].includes(r.body.level));
  assert.ok(Number.isFinite(r.body.score));
});

// ── Vulnerabilities ──────────────────────────────────────────────────────────
test('GET /api/vulns paginates with default sort=priority', async () => {
  const r = await get('/api/vulns?limit=5');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
  assert.ok(r.body.length <= 5);
  if (r.body.length) {
    assertHas(r.body[0], ['cve_id','severity','kev','epss_score','has_public_poc'], 'vuln row');
  }
});

test('GET /api/vulns?sort=epss honors the sort param', async () => {
  const r = await get('/api/vulns?sort=epss&limit=10');
  assert.equal(r.status, 200);
  // EPSS desc — first row's epss_score should be >= second's (where both are not null)
  const filled = r.body.filter(v => v.epss_score != null);
  for (let i = 1; i < filled.length; i++) {
    assert.ok(Number(filled[i-1].epss_score) >= Number(filled[i].epss_score),
      `EPSS not descending at index ${i}`);
  }
});

test('GET /api/vulns/priority returns priority_score', async () => {
  const r = await get('/api/vulns/priority?limit=5');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
  if (r.body.length) {
    assertHas(r.body[0], ['cve_id', 'priority_score'], 'priority row');
  }
});

// rank-compare sorts ~200k rows twice, so it needs more than the default timeout.
const RANK_COMPARE_MS = 20000;
const num = (v) => (v === null ? null : Number(v));

test('GET /api/vulns/rank-compare returns both lists over one population', async () => {
  const r = await get('/api/vulns/rank-compare?limit=25', { timeoutMs: RANK_COMPARE_MS });
  assert.equal(r.status, 200);
  assertHas(r.body, ['snapshot_at', 'population_count', 'top_by_cvss', 'top_by_priority'],
    'rank-compare');
  assert.ok(r.body.population_count > 0, 'population_count should be positive');
  assert.equal(r.body.top_by_cvss.length, 25);
  assert.equal(r.body.top_by_priority.length, 25);
  for (const list of ['top_by_cvss', 'top_by_priority']) {
    assertHas(r.body[list][0], ['cve_id', 'vendor', 'product', 'cvss_score', 'severity',
      'epss_score', 'epss_percentile', 'kev', 'has_public_poc', 'has_metasploit_module',
      'priority_score', 'cvss_rank', 'priority_rank'], `${list} row`);
  }
  // Every row carries its rank in the other list, which is the whole point of the endpoint.
  assert.ok(r.body.top_by_cvss.every(v => v.priority_rank >= 1));
  assert.ok(r.body.top_by_priority.every(v => v.cvss_rank >= 1));
});

test('GET /api/vulns/rank-compare orders each list by its own rank, ties broken as documented',
  async () => {
    const r = await get('/api/vulns/rank-compare?limit=50', { timeoutMs: RANK_COMPARE_MS });
    assert.equal(r.status, 200);
    const { top_by_cvss: byCvss, top_by_priority: byPri } = r.body;

    byCvss.forEach((v, i) => assert.equal(v.cvss_rank, i + 1, 'cvss_rank is dense from 1'));
    byPri.forEach((v, i) => assert.equal(v.priority_rank, i + 1, 'priority_rank is dense from 1'));

    // CVSS list: score desc, then published desc, then cve_id asc.
    let tiesSeen = 0;
    for (let i = 1; i < byCvss.length; i++) {
      const a = byCvss[i - 1], b = byCvss[i];
      assert.ok(num(a.cvss_score) >= num(b.cvss_score),
        `cvss not descending at ${b.cve_id}`);
      if (num(a.cvss_score) === num(b.cvss_score)) {
        tiesSeen++;
        if (a.published_at && b.published_at && a.published_at === b.published_at) {
          assert.ok(a.cve_id < b.cve_id, `cve_id tie-break at ${b.cve_id}`);
        }
      }
    }
    assert.ok(tiesSeen > 0, 'expected CVSS ties in the top 50 to exercise the tie-break');

    // Priority list: score desc, then CVSS desc, then cve_id asc.
    tiesSeen = 0;
    for (let i = 1; i < byPri.length; i++) {
      const a = byPri[i - 1], b = byPri[i];
      assert.ok(num(a.priority_score) >= num(b.priority_score),
        `priority not descending at ${b.cve_id}`);
      if (num(a.priority_score) === num(b.priority_score)) {
        tiesSeen++;
        assert.ok(num(a.cvss_score) >= num(b.cvss_score),
          `cvss tie-break at ${b.cve_id}`);
        if (num(a.cvss_score) === num(b.cvss_score)) {
          assert.ok(a.cve_id < b.cve_id, `cve_id tie-break at ${b.cve_id}`);
        }
      }
    }
    assert.ok(tiesSeen > 0, 'expected priority ties in the top 50 to exercise the tie-break');
  });

test('GET /api/vulns/rank-compare caps limit at 100', async () => {
  const r = await get('/api/vulns/rank-compare?limit=500', { timeoutMs: RANK_COMPARE_MS });
  assert.equal(r.status, 200);
  assert.equal(r.body.top_by_cvss.length, 100);
  assert.equal(r.body.top_by_priority.length, 100);
});

test('GET /api/vulns/epss sorted by epss desc', async () => {
  const r = await get('/api/vulns/epss?limit=5');
  assert.equal(r.status, 200);
  for (let i = 1; i < r.body.length; i++) {
    assert.ok(Number(r.body[i-1].epss_score) >= Number(r.body[i].epss_score));
  }
});

test('GET /api/vulns/:cve_id/detail separates cited attribution from inference', async () => {
  const r = await get('/api/vulns/CVE-2024-3400/detail');
  assert.equal(r.status, 200);
  assertHas(r.body, ['citedAttribution', 'threatActors'], 'detail');
  // Cited attribution is a published claim with a reference. Needs the attribution
  // ingest to have run; on an instance without it the list is empty, which is correct.
  for (const c of r.body.citedAttribution) {
    assertHas(c, ['actor_name', 'source', 'confidence', 'evidence_types', 'references'],
      'cited row');
    assert.ok(c.references.length, 'cited attribution must carry a reference');
  }
  // The inferred list must say so on every row, or a reader takes it for attribution.
  for (const a of r.body.threatActors) {
    assert.equal(a.attributed, false);
    assert.match(a.basis, /not attribution/);
  }
});

test('GET /api/vulns/:cve_id returns 404 on bogus id', async () => {
  const r = await get('/api/vulns/CVE-9999-99999');
  assert.equal(r.status, 404);
});

test('GET /api/exploits/stats has counts', async () => {
  const r = await get('/api/exploits/stats');
  assert.equal(r.status, 200);
  assertHas(r.body, ['exploit_db_count', 'metasploit_count', 'any_poc_count'], 'exploits/stats');
});

// ── Threat actors / MITRE / Sigma ────────────────────────────────────────────
test('GET /api/actors returns array', async () => {
  const r = await get('/api/actors');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
});

test('GET /api/mitre/stats has tactic + totals', async () => {
  const r = await get('/api/mitre/stats');
  assert.equal(r.status, 200);
  assertHas(r.body, ['tacticCounts', 'topTechniques', 'tacticUsage', 'totals'], 'mitre/stats');
});

test('GET /api/mitre/technique/T1190 includes sigmaRules array', async () => {
  const r = await get('/api/mitre/technique/T1190');
  assert.equal(r.status, 200);
  assertHas(r.body, ['technique', 'actors', 'sigmaRules', 'sigmaRuleCount'], 'technique detail');
  assert.ok(Array.isArray(r.body.sigmaRules));
});

test('GET /api/sigma/stats has totals', async () => {
  const r = await get('/api/sigma/stats');
  assert.equal(r.status, 200);
  assertHas(r.body.totals, ['total_rules', 'techniques_covered'], 'sigma totals');
});

// ── Assets / exposure ────────────────────────────────────────────────────────
test('GET /api/assets returns inventory with counts', async () => {
  const r = await get('/api/assets');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
  if (r.body.length) {
    assertHas(r.body[0], ['name', 'criticality', 'total_cves', 'kev_count'], 'asset row');
  }
});

test('GET /api/exposure/stats has totals', async () => {
  const r = await get('/api/exposure/stats');
  assert.equal(r.status, 200);
  assertHas(r.body, ['total_assets', 'exposed_assets', 'exposing_cves'], 'exposure/stats');
});

test('GET /api/exposure returns priority-sorted list', async () => {
  const r = await get('/api/exposure?limit=3');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
});

// ── CWE ──────────────────────────────────────────────────────────────────────
test('GET /api/cwe/top returns weakness counts', async () => {
  const r = await get('/api/cwe/top?limit=5');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
  if (r.body.length) {
    assertHas(r.body[0], ['id', 'name', 'cve_count'], 'cwe top row');
    assert.match(r.body[0].id, /^CWE-\d+$/);
  }
});

test('GET /api/cwe/:id returns weakness + cves', async () => {
  const r = await get('/api/cwe/CWE-79');
  assert.equal(r.status, 200);
  assertHas(r.body, ['cwe', 'vulnerabilities'], 'cwe detail');
});

test('GET /api/cwe/INVALID rejects', async () => {
  const r = await get('/api/cwe/INVALID');
  assert.equal(r.status, 400);
});

// ── Feed ─────────────────────────────────────────────────────────────────────
test('GET /api/feed/health reports per-source', async () => {
  const r = await get('/api/feed/health');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
  if (r.body.length) {
    assertHas(r.body[0], ['source', 'status', 'last_run_status'], 'feed health row');
  }
});

test('GET /api/feed returns array', async () => {
  const r = await get('/api/feed?limit=5');
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.body));
});

// ── Auth gate ────────────────────────────────────────────────────────────────
test('POST /api/incidents without token returns 401', async () => {
  const r = await get('/api/incidents', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title: 'smoke test (should fail)' }),
  });
  assert.equal(r.status, 401);
});

test('POST /api/incidents with bad token returns 401', async () => {
  const r = await get('/api/incidents', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer not-a-real-token-12345',
    },
    body: JSON.stringify({ title: 'smoke test (should fail)' }),
  });
  assert.equal(r.status, 401);
});

// ── Misroute ─────────────────────────────────────────────────────────────────
test('GET /api/no-such-thing returns JSON 404 not SPA', async () => {
  const r = await get('/api/no-such-thing');
  assert.equal(r.status, 404);
  assert.equal(r.body.error, 'not found');
});
