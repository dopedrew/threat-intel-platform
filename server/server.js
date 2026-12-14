const express     = require('express');
const cors        = require('cors');
const morgan      = require('morgan');
const rateLimit   = require('express-rate-limit');
const path        = require('path');
const crypto      = require('crypto');
require('dotenv').config();

const db = require('./db');

// ── env validation ───────────────────────────────────────────────────────────
const REQUIRED_ENV = ['CTI_API_TOKEN', 'CTI_ALLOWED_ORIGINS'];
const missing = REQUIRED_ENV.filter((k) => !process.env[k]);
if (missing.length) {
  console.error(`[server] missing required env: ${missing.join(', ')}`);
  process.exit(2);
}

const PORT = parseInt(process.env.PORT || '3010');
const NODE_ENV = process.env.NODE_ENV || 'development';
const API_TOKEN = process.env.CTI_API_TOKEN;
const ALLOWED_ORIGINS = process.env.CTI_ALLOWED_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // behind NPM/Cloudflare

// ── middleware ───────────────────────────────────────────────────────────────
app.use(morgan(NODE_ENV === 'production' ? 'combined' : 'dev'));
// 256kb is plenty for normal POSTs but SBOM imports (CycloneDX) can hit a few MB.
app.use(express.json({ limit: '5mb' }));

app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true); // server-to-server / curl
    if (ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
    return cb(new Error('CORS: origin not allowed'));
  },
}));

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api/', apiLimiter);

const writeLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
});

// Bearer auth gate. Accepts either:
//   1. The master CTI_API_TOKEN (implicit admin scope), or
//   2. A scoped api_tokens row matching the required scope (or 'admin').
//
// Use requireAuth alone for "any authenticated caller" (rare).
// Use requireScope('foo:write') on routes that need a specific scope.
function _matchesMaster(supplied) {
  const expected = Buffer.from(API_TOKEN);
  const sup = Buffer.from(supplied);
  return sup.length === expected.length && crypto.timingSafeEqual(sup, expected);
}

async function _resolveScopedToken(rawToken) {
  const hash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const { rows } = await db.query(
    `SELECT id, name, scopes, expires_at, revoked_at
     FROM api_tokens
     WHERE token_sha256 = $1
       AND revoked_at IS NULL
       AND (expires_at IS NULL OR expires_at > NOW())
     LIMIT 1`, [hash]);
  if (!rows.length) return null;
  // Best-effort touch; don't await
  db.query(`UPDATE api_tokens SET last_used_at = NOW() WHERE id = $1`, [rows[0].id])
    .catch(() => {});
  return rows[0];
}

function requireScope(scope) { return _gate(scope); }

function _gate(scope) {
  return async (req, res, next) => {
    try {
      const header = req.get('authorization') || '';
      const m = header.match(/^Bearer\s+(.+)$/i);
      if (!m) return res.status(401).json({ error: 'auth required' });
      const raw = m[1].trim();
      if (_matchesMaster(raw)) {
        req.auth = { kind: 'master', scopes: ['*'] };
        return next();
      }
      const t = await _resolveScopedToken(raw);
      if (!t) return res.status(401).json({ error: 'invalid token' });
      const has = (t.scopes || []).includes(scope) || (t.scopes || []).includes('admin');
      if (scope && !has) return res.status(403).json({ error: 'scope required', scope });
      req.auth = { kind: 'scoped', tokenId: t.id, name: t.name, scopes: t.scopes };
      next();
    } catch (e) { next(e); }
  };
}

// ── input validators ─────────────────────────────────────────────────────────
const SEVERITIES   = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE']);
const PATCH_STATUS = new Set(['pending', 'open', 'in_progress', 'patched', 'accepted_risk', 'wont_fix']);
const PATCH_PRI    = new Set(['critical', 'high', 'medium', 'low']);
const INC_STATUS   = new Set(['open', 'active', 'monitoring', 'resolved', 'closed']);
const INC_TYPE     = new Set(['incident', 'breach', 'campaign', 'supply_chain', 'phishing', 'malware', 'other']);

function asStringArray(v) {
  if (!Array.isArray(v)) return null;
  return v.filter((x) => typeof x === 'string').slice(0, 200);
}

// Audit log middleware — fires AFTER each mutating request settles, so
// req.auth populated by route-level requireScope/requireMaster is visible.
const REDACT_KEYS = new Set(['token','secret','password','api_key','authorization']);
function _redactBody(b) {
  if (!b || typeof b !== 'object') return b;
  if (Array.isArray(b)) return b.map(_redactBody);
  const out = {};
  for (const [k, v] of Object.entries(b)) {
    out[k] = REDACT_KEYS.has(k.toLowerCase()) ? '<redacted>' : _redactBody(v);
  }
  return out;
}
app.use((req, res, next) => {
  res.on('finish', () => {
    if (!['POST','PUT','DELETE'].includes(req.method)) return;
    if (res.statusCode >= 400) return;
    if (!req.path.startsWith('/api/')) return;
    const actor = req.auth?.kind === 'master' ? 'master'
                : req.auth?.kind === 'scoped' ? (req.auth.name || 'scoped-token')
                : 'anonymous';
    const parts = req.path.split('/').filter(Boolean); // ['api', 'incidents', '5']
    let target_kind = parts[1] || null;
    let target_id   = parts[2] || null;
    if (target_kind === 'entities' && parts.length >= 4) {
      target_kind = parts[2];      // 'cve' | 'actor' | …
      target_id   = parts[3];
    } else if (target_kind === 'admin' && parts.length >= 3) {
      target_kind = parts[2];
      target_id   = parts[3] || null;
    }
    db.query(
      `INSERT INTO audit_log (actor, actor_kind, method, path, status, target_kind, target_id, payload, ip, user_agent)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [actor, req.auth?.kind || 'anonymous', req.method, req.path, res.statusCode,
       target_kind, target_id, JSON.stringify(_redactBody(req.body || {})),
       req.ip, (req.get('user-agent') || '').slice(0, 200)]
    ).catch(e => console.error('[audit] insert failed:', e.message));
  });
  next();
});

// ── Public landing + OG card (whitelisted in Authentik skip_path_regex) ──
// These two paths bypass auth at the outpost so link previews can be crawled.
// The dashboard itself lives under /app and stays gated.
const SERVED = path.join(__dirname, '../served');
app.get('/', (_, res) => res.sendFile(path.join(SERVED, 'index.html')));
app.get('/og.png', (_, res) => res.sendFile(path.join(SERVED, 'og.png')));
app.get('/robots.txt', (_, res) => res.sendFile(path.join(SERVED, 'robots.txt')));
app.get('/favicon.ico', (_, res) => res.sendFile(path.join(SERVED, 'favicon.ico')));
app.get('/apple-touch-icon.png', (_, res) => res.sendFile(path.join(SERVED, 'apple-touch-icon.png')));
app.get('/apple-touch-icon-precomposed.png', (_, res) => res.sendFile(path.join(SERVED, 'apple-touch-icon.png')));

// ── Public Exposure Scorecard lead magnet (whitelisted in Authentik) ──────────
// Public form page + intake API. The scan runs out-of-band in the scorecard
// worker (queries vulnerabilities, records the lead); this endpoint only
// validates, captcha-checks, and enqueues into scorecard_requests.
app.get('/scorecard', (_, res) => res.sendFile(path.join(SERVED, 'scorecard.html')));

async function verifyTurnstile(token, ip) {
  const secret = process.env.TURNSTILE_SECRET;
  if (!secret) return true; // captcha disabled if unset
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret, response: token || '', remoteip: ip || '' }),
    });
    return !!(await r.json()).success;
  } catch { return false; }
}
app.post('/api/scorecard', writeLimiter, async (req, res, next) => {
  try {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    const { org, email, domain, authorized, turnstileToken } = req.body || {};
    if (!org || !email || !domain) return res.status(400).json({ error: 'Company, email and domain are required.' });
    if (!authorized) return res.status(400).json({ error: 'Please confirm you are authorized to assess this domain.' });
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(email))) return res.status(400).json({ error: 'Please enter a valid email address.' });
    const cleanDomain = String(domain).toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleanDomain)) return res.status(400).json({ error: 'Please enter a valid domain (e.g. acme.com).' });
    if (!(await verifyTurnstile(turnstileToken, ip))) return res.status(400).json({ error: 'Captcha verification failed. Please try again.' });
    await db.query(
      `INSERT INTO scorecard_requests (org, email, domain, authorized, ip, status) VALUES ($1, $2, $3, true, $4, 'queued')`,
      [String(org).slice(0, 200), String(email).slice(0, 200), cleanDomain, ip.slice(0, 64)]);
    res.json({ ok: true, message: 'Thanks. Your exposure scorecard is being generated and will arrive in your inbox shortly.' });
  } catch (e) { next(e); }
});

// ── Collector intake: client-engagement SBOM upload (whitelisted in Authentik) ─
// Authenticated by an engagement token (collector_tokens). Enqueues a
// review_only scorecard request carrying the uploaded inventory; the worker
// scores it and sends the analyst a DRAFT to review (not the client).
app.post('/api/collector', writeLimiter, async (req, res, next) => {
  try {
    const { token, hostname, os, email, exposure, criticality, sbom } = req.body || {};
    if (!token) return res.status(400).json({ error: 'Missing engagement token.' });
    if (!sbom || !Array.isArray(sbom.components))
      return res.status(400).json({ error: 'Missing or invalid SBOM.' });
    const { rows } = await db.query(
      `SELECT id, org, email FROM collector_tokens
       WHERE token=$1 AND (expires_at IS NULL OR expires_at > now())`, [String(token)]);
    if (!rows.length) return res.status(403).json({ error: 'Invalid or expired engagement token.' });
    const tok = rows[0];
    const exp  = ['external','dmz','internal','airgapped'].includes(exposure) ? exposure : 'internal';
    const crit = ['critical','high','medium','low'].includes(criticality) ? criticality : 'high';
    const software = sbom.components.slice(0, 5000)
      .filter(c => c && c.name)
      .map(c => ({ name: String(c.name).toLowerCase(), version: String(c.version || '') }));
    const host = String(hostname || 'client-host').slice(0, 200);
    const asset = { hostname: host, os: String(os || '').slice(0, 120),
                    exposure: exp, criticality: crit, software, tags: ['collector'] };
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
      .split(',')[0].trim().slice(0, 64);
    await db.query(
      `INSERT INTO scorecard_requests (org, email, domain, authorized, ip, status, assets, review_only)
       VALUES ($1,$2,$3,true,$4,'queued',$5,true)`,
      [tok.org, String(email || tok.email || '').slice(0, 200), host, ip, JSON.stringify([asset])]);
    await db.query(`UPDATE collector_tokens SET used_at=now() WHERE id=$1`, [tok.id]);
    res.json({ ok: true,
      message: `Inventory received for ${host} (${software.length} components). The operator will review and follow up.` });
  } catch (e) { next(e); }
});

// ── Internal: mint a collector engagement token ──────────────────────────────
// NOT whitelisted in Authentik, so both routes require login (operator-only).
// The page form calls the API same-origin behind the same Authentik session.
app.get('/admin/mint-token', (_, res) => res.sendFile(path.join(SERVED, 'mint-token.html')));
app.post('/api/collector/token', writeLimiter, async (req, res, next) => {
  try {
    const { org, email, days, note } = req.body || {};
    if (!org) return res.status(400).json({ error: 'Client organization is required.' });
    const d = Math.min(365, Math.max(1, parseInt(days) || 30));
    const token = 'c3clt_' + crypto.randomBytes(18).toString('base64url');
    const { rows } = await db.query(
      `INSERT INTO collector_tokens (token, org, email, note, expires_at)
       VALUES ($1,$2,$3,$4, now() + ($5 || ' days')::interval) RETURNING expires_at`,
      [token, String(org).slice(0, 200), String(email || '').slice(0, 200),
       String(note || '').slice(0, 300), String(d)]);
    const cmd = `python3 client_collector.py --token ${token} `
      + `--email ${email || 'their-contact@example.com'} --exposure internal`;
    res.json({ ok: true, token, expires: rows[0].expires_at, command: cmd });
  } catch (e) { next(e); }
});

// ── Internal: list exposure assessments (gated; powers the dashboard view) ────
app.get('/api/assessments', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT r.id, r.created_at, r.org, r.email, r.domain, r.status, r.review_only,
             l.score, l.grade, l.kev, l.critical, l.finding_count
      FROM scorecard_requests r
      LEFT JOIN scorecard_leads l ON l.request_id = r.id
      ORDER BY r.created_at DESC
      LIMIT 300`);
    res.json(rows);
  } catch (e) { next(e); }
});

// ── Public read-only sample page (gateless; exposed via Authentik skip_path) ──
app.get('/sample', async (_req, res, next) => {
  try {
    const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
    const fmt = n => Number(n || 0).toLocaleString('en-US');
    const { rows: [s] } = await db.query(`
      SELECT
        (SELECT COUNT(*) FROM vulnerabilities)                           AS total_vulns,
        (SELECT COUNT(*) FROM vulnerabilities WHERE kev)                 AS kev_count,
        (SELECT COUNT(*) FROM vulnerabilities WHERE severity='CRITICAL') AS critical_count,
        (SELECT COUNT(*) FROM vulnerabilities WHERE has_public_poc)      AS poc_count,
        (SELECT COUNT(*) FROM vulnerabilities WHERE epss_score > 0.5)    AS high_epss_count
    `);
    const { rows: vulns } = await db.query(`
      SELECT cve_id, vendor, product, description, severity, cvss_score,
             kev, epss_percentile, has_public_poc
      FROM vulnerabilities
      WHERE severity IN ('CRITICAL','HIGH')
        AND (kev = true OR has_public_poc = true OR epss_percentile > 0.9)
      ORDER BY (kev::int*40 + has_public_poc::int*25
                + (CASE severity WHEN 'CRITICAL' THEN 25 WHEN 'HIGH' THEN 15 ELSE 0 END)
                + COALESCE(epss_percentile,0)*10) DESC, cvss_score DESC NULLS LAST
      LIMIT 15
    `);
    const sevColor = { CRITICAL:'#f38ba8', HIGH:'#fab387', MEDIUM:'#f9e2af', LOW:'#a6e3a1' };
    const trs = vulns.map(v => {
      const epss = v.epss_percentile != null ? (Number(v.epss_percentile)*100).toFixed(1)+'%' : '—';
      const cvss = v.cvss_score != null ? Number(v.cvss_score).toFixed(1) : '—';
      const tags = [ v.kev ? '<span class="tag kev">KEV</span>' : '',
                     v.has_public_poc ? '<span class="tag poc">PoC</span>' : '' ].join('');
      const desc = esc((v.description || '').slice(0, 165));
      const prod = esc([v.vendor, v.product].filter(Boolean).join(' '));
      return `<tr><td class="cve" data-label="CVE">${esc(v.cve_id)}</td>
        <td data-label="Severity"><span class="sev" style="color:${sevColor[v.severity]||'#94a3b8'}">${esc(v.severity||'')}</span></td>
        <td class="num" data-label="CVSS">${cvss}</td><td class="num" data-label="EPSS">${epss}</td>
        <td data-label="Flags">${tags || '<span class="muted">—</span>'}</td>
        <td class="desc" data-label="Detail">${prod ? `<div class="prod">${prod}</div>` : ''}${desc}</td></tr>`;
    }).join('');
    res.set('Cache-Control', 'public, max-age=300');
    res.send(`<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Live Sample · Threat Intelligence Platform</title>
<meta name="robots" content="noindex">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Ctext y='20' font-size='20'%3E%F0%9F%9B%A1%EF%B8%8F%3C/text%3E%3C/svg%3E">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--cyan:#38bdf8;--green:#22c55e;--grey:#94a3b8;--ink:#e7edf5}
body{background:radial-gradient(1100px 700px at 78% -12%,#16263f 0,#0b0f17 60%);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;min-height:100vh;-webkit-font-smoothing:antialiased}
.wrap{width:100%;max-width:1100px;margin:0 auto;padding:32px 22px 48px}
.top{display:flex;align-items:center;gap:13px}
.mark{width:44px;height:44px;border-radius:12px;border:2px solid var(--cyan);display:flex;align-items:center;justify-content:center;font-weight:800;color:var(--cyan)}
.brand{font-size:19px;font-weight:700}
.badge{margin-left:auto;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--green);background:rgba(34,197,94,.10);border:1px solid rgba(34,197,94,.30);padding:7px 13px;border-radius:999px}
h1{font-size:clamp(26px,4vw,38px);font-weight:800;margin-top:20px;letter-spacing:-.01em}
.lede{margin-top:10px;max-width:780px;color:#c7d2e1;font-size:15px;line-height:1.5}
.stats{margin-top:24px;display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}
.stat{background:rgba(18,26,40,.7);border:1px solid rgba(148,163,184,.14);border-radius:13px;padding:15px}
.stat b{display:block;font-size:23px;color:var(--green)}
.stat span{font-size:12px;color:var(--grey)}
h2{margin-top:34px;font-size:13px;color:var(--grey);font-weight:600;letter-spacing:.04em;text-transform:uppercase}
.tbl{margin-top:12px;width:100%;border-collapse:collapse;background:rgba(18,26,40,.5);border:1px solid rgba(148,163,184,.14);border-radius:13px;overflow:hidden}
.tbl th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--grey);padding:11px 12px;border-bottom:1px solid rgba(148,163,184,.18)}
.tbl td{padding:11px 12px;border-bottom:1px solid rgba(148,163,184,.08);font-size:13px;vertical-align:top}
.tbl tr:last-child td{border-bottom:none}
.cve{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--cyan);white-space:nowrap}
.num{text-align:right;font-variant-numeric:tabular-nums}
.sev{font-weight:700;font-size:12px}
.tag{display:inline-block;font-size:10px;font-weight:700;letter-spacing:.04em;padding:2px 7px;border-radius:6px;margin-right:4px}
.tag.kev{color:#f38ba8;background:rgba(243,139,168,.12);border:1px solid rgba(243,139,168,.3)}
.tag.poc{color:#fab387;background:rgba(250,179,135,.12);border:1px solid rgba(250,179,135,.3)}
.desc{color:#bcc8d8;max-width:440px}.prod{color:#8aa0bb;font-size:12px;margin-bottom:2px}.muted{color:#56627a}
.cta{margin-top:30px;display:flex;gap:12px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;text-decoration:none;font-weight:700;font-size:15px;padding:12px 22px;border-radius:11px}
.btn.primary{color:#04121f;background:linear-gradient(135deg,var(--cyan),var(--green))}
.btn.ghost{color:var(--ink);border:1px solid rgba(148,163,184,.35)}
.note{margin-top:18px;color:var(--grey);font-size:12.5px;line-height:1.5}

@media (max-width:640px){
.tbl thead{display:none}
.tbl,.tbl tbody,.tbl tr,.tbl td{display:block;width:100%}
.tbl tr{border:1px solid rgba(148,163,184,.18);border-radius:10px;margin-bottom:10px;background:rgba(18,26,40,.6)}
.tbl td{display:flex;justify-content:space-between;gap:12px;padding:8px 13px;border:none !important;text-align:right;max-width:none !important;white-space:normal}
.tbl td::before{content:attr(data-label);text-align:left;color:var(--grey);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;flex:0 0 36%;white-space:nowrap}
.tbl td.desc{flex-direction:column;text-align:left;gap:4px}
.tbl td.desc::before{flex:none}
}
</style></head><body><div class="wrap">
<div class="top"><div class="mark">TI</div><div class="brand">Threat Intel</div><div class="badge">Live Sample</div></div>
<h1>A live look inside the platform</h1>
<p class="lede">A read only snapshot of current data, queried live from the platform right now. The full interactive dashboard adds search, asset matching, EPSS and CVSS charts, MITRE ATT&CK mapping, and Sigma detections behind sign in.</p>
<div class="stats">
<div class="stat"><b>${fmt(s.total_vulns)}</b><span>vulnerabilities tracked</span></div>
<div class="stat"><b>${fmt(s.kev_count)}</b><span>CISA KEV entries</span></div>
<div class="stat"><b>${fmt(s.critical_count)}</b><span>critical severity</span></div>
<div class="stat"><b>${fmt(s.poc_count)}</b><span>with public PoC</span></div>
<div class="stat"><b>${fmt(s.high_epss_count)}</b><span>EPSS over 50%</span></div>
</div>
<h2>Top prioritized vulnerabilities right now</h2>
<table class="tbl"><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>EPSS pct</th><th>Flags</th><th>Detail</th></tr></thead><tbody>${trs}</tbody></table>
<div class="cta"><a class="btn primary" href="/app">Launch full dashboard</a><a class="btn ghost" href="/">Back to home</a></div>
<p class="note">Prioritization weighs CISA KEV status, public exploit availability, severity, and EPSS percentile. Sample limited to the top 15 entries.</p>
</div></body></html>`);
  } catch(e) { next(e); }
});


// Static frontend (index:false so the SPA index is not auto-served at /)
app.use(express.static(path.join(__dirname, '../dist'), { index: false }));

// ── Health ──────────────────────────────────────────────────────────────────
app.get('/api/health', (_, res) => res.json({ ok: true, ts: new Date() }));

// A search term is user input: keep its regex metacharacters literal.
function escapeRe(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// ── Full-text search (vulns + intel_feed) ───────────────────────────────────
app.get('/api/search', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    if (q.length < 2) return res.json({ vulnerabilities: [], intel: [] });
    const limit = Math.min(50, Math.max(1, parseInt(req.query.limit || '20')));

    // websearch_to_tsquery handles "quoted phrases", -negation, OR — friendly to a search box.
    // Fall back to plainto_tsquery if websearch can't parse (rare).
    const vulns = (await db.query(`
      SELECT cve_id, severity, cvss_score, kev, published_at, vendor, product,
             epss_score, has_public_poc,
             ts_rank(search_tsv, websearch_to_tsquery('english', $1)) AS rank,
             LEFT(description, 200) AS description_snippet
      FROM vulnerabilities
      WHERE search_tsv @@ websearch_to_tsquery('english', $1)
      ORDER BY rank DESC,
               (kev::int*40 + has_public_poc::int*25 +
                CASE severity WHEN 'CRITICAL' THEN 25 WHEN 'HIGH' THEN 15 ELSE 0 END +
                COALESCE(epss_percentile,0)*10) DESC
      LIMIT $2`, [q, limit])).rows;

    const intel = (await db.query(`
      SELECT id, type, ref_id, title, source, severity, occurred_at, tags,
             ts_rank(search_tsv, websearch_to_tsquery('english', $1)) AS rank
      FROM intel_feed
      WHERE search_tsv @@ websearch_to_tsquery('english', $1)
      ORDER BY rank DESC, occurred_at DESC NULLS LAST
      LIMIT $2`, [q, limit])).rows;

    // Regex, not tsvector: to_tsvector mangles names like CyberStrikeAI and
    // artex_backdoored_tomicdd, and a tool list is short enough not to need the index.
    const tooling = (await db.query(`
      SELECT id, name, kind, attack_id, source, watched, last_seen, feed_count,
             LEFT(description, 200) AS description_snippet
      FROM tooling
      WHERE name ~* $1 OR coalesce(aliases::text,'') ~* $1
         OR coalesce(attack_id,'') ~* $1 OR coalesce(description,'') ~* $1
      ORDER BY watched DESC, feed_count DESC, name
      LIMIT $2`, [`\\m${escapeRe(q)}`, limit])).rows;

    res.json({ q, vulnerabilities: vulns, intel, tooling });
  } catch(e) { next(e); }
});

// ── Stats (overview) ────────────────────────────────────────────────────────
app.get('/api/stats', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT
        (SELECT COUNT(*) FROM vulnerabilities)                                  AS total_vulns,
        (SELECT COUNT(*) FROM vulnerabilities WHERE kev)                        AS kev_count,
        (SELECT COUNT(*) FROM vulnerabilities WHERE exploited)                  AS exploited_count,
        (SELECT COUNT(*) FROM vulnerabilities WHERE severity='CRITICAL')        AS critical_count,
        (SELECT COUNT(*) FROM vulnerabilities WHERE has_public_poc)             AS poc_count,
        (SELECT COUNT(*) FROM vulnerabilities WHERE epss_score > 0.5)           AS high_epss_count,
        (SELECT COUNT(*) FROM threat_actors)                                    AS total_actors,
        (SELECT COUNT(*) FROM incidents)                                        AS total_incidents,
        (SELECT COUNT(*) FROM intel_feed)                                       AS total_feed,
        (SELECT COUNT(*) FROM intel_feed WHERE occurred_at > NOW()-INTERVAL '24 hours') AS ioc_today
    `);
    res.json(rows[0]);
  } catch(e) { next(e); }
});

// ── Threat Level ─────────────────────────────────────────────────────────────
app.get('/api/threat-level', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT
        (SELECT COUNT(*) FROM vulnerabilities WHERE kev=true AND added_to_kev > NOW()-INTERVAL '30 days') AS recent_kev,
        (SELECT COUNT(*) FROM intel_feed WHERE severity IN ('HIGH','CRITICAL')
          AND occurred_at > NOW()-INTERVAL '7 days'
          AND source IN ('ThreatFox','MalwareBazaar','GitHub Advisory')) AS high_iocs,
        (SELECT COUNT(*) FROM vulnerabilities WHERE severity='CRITICAL') AS critical_vulns,
        (SELECT COUNT(*) FROM threat_actors) AS total_actors
    `);
    const r = rows[0];
    const kevScore  = Math.min(40, parseInt(r.recent_kev) * 1.3);
    const iocScore  = Math.min(20, parseInt(r.high_iocs) * 0.5);
    const critScore = Math.min(40, parseInt(r.critical_vulns) * 0.2);
    const score = Math.round(Math.min(100, kevScore + iocScore + critScore));
    const level = score >= 75 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 25 ? 'MODERATE' : 'LOW';
    const color = { CRITICAL:'#f38ba8', HIGH:'#fab387', MODERATE:'#f9e2af', LOW:'#a6e3a1' }[level];
    res.json({ level, score, color, stats: r });
  } catch(e) { next(e); }
});

// ── Vulnerabilities ──────────────────────────────────────────────────────────
// The one priority formula: KEV + public exploit + severity + EPSS percentile, max 100.
// Every ranking (sort, /vulns/priority, /exposure, /vulns/rank-compare) reads it from
// here so the lists cannot drift apart. `t` is a table alias from this file, never input.
const priorityScore = (t = '') =>
  `(${t}kev::int * 40` +
  ` + ${t}has_public_poc::int * 25` +
  ` + (CASE ${t}severity WHEN 'CRITICAL' THEN 25 WHEN 'HIGH' THEN 15 ELSE 0 END)` +
  ` + COALESCE(${t}epss_percentile, 0) * 10)`;

const VULN_SORTS = {
  cvss:      'cvss_score DESC NULLS LAST, published_at DESC',
  epss:      'epss_score DESC NULLS LAST, cvss_score DESC NULLS LAST',
  date:      'published_at DESC NULLS LAST',
  exploit:   '(has_public_poc)::int DESC, epss_score DESC NULLS LAST, cvss_score DESC NULLS LAST',
  priority:  priorityScore() + ' DESC, cvss_score DESC NULLS LAST',
};

app.get('/api/vulns', async (req, res, next) => {
  try {
    const limit  = Math.min(500, Math.max(1, parseInt(req.query.limit  || '50')));
    const offset = Math.max(0, parseInt(req.query.offset || '0'));
    const { kev, severity, q, has_exploit } = req.query;
    const sort = VULN_SORTS[String(req.query.sort || 'priority')] || VULN_SORTS.priority;
    const conditions = [];
    const params = [];
    if (kev === 'true') conditions.push('kev = true');
    if (has_exploit === 'true') conditions.push('has_public_poc = true');
    if (severity && SEVERITIES.has(String(severity).toUpperCase())) {
      params.push(String(severity).toUpperCase());
      conditions.push(`severity = $${params.length}`);
    }
    if (q && typeof q === 'string') {
      const term = q.trim();
      if (term && !/[\s%_]/.test(term)) {
        params.push(`\\m${escapeRe(term)}`);
        conditions.push(`(cve_id ~* $${params.length} OR coalesce(description,'') ~* $${params.length}
                          OR coalesce(product,'') ~* $${params.length} OR coalesce(vendor,'') ~* $${params.length})`);
      } else {
        params.push(`%${term}%`);
        conditions.push(`(cve_id ILIKE $${params.length} OR description ILIKE $${params.length} OR product ILIKE $${params.length} OR vendor ILIKE $${params.length})`);
      }
    }
    const where = conditions.length ? 'WHERE ' + conditions.join(' AND ') : '';
    params.push(limit, offset);
    const { rows } = await db.query(
      `SELECT id,cve_id,vendor,product,description,severity,cvss_score,
              exploited,kev,published_at,added_to_kev,source,
              epss_score,epss_percentile,
              has_exploit_db,has_metasploit_module,has_public_poc
       FROM vulnerabilities ${where}
       ORDER BY ${sort}
       LIMIT $${params.length-1} OFFSET $${params.length}`, params);
    res.json(rows);
  } catch(e) { next(e); }
});

app.get('/api/vulns/stats', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT
        COUNT(*) as total,
        COUNT(*) FILTER (WHERE severity='CRITICAL') as critical,
        COUNT(*) FILTER (WHERE severity='HIGH') as high,
        COUNT(*) FILTER (WHERE severity='MEDIUM') as medium,
        COUNT(*) FILTER (WHERE severity='LOW') as low,
        COUNT(*) FILTER (WHERE kev=true) as kev_count,
        COUNT(*) FILTER (WHERE exploited=true) as exploited,
        ROUND(AVG(cvss_score) FILTER (WHERE cvss_score IS NOT NULL)::numeric, 1) as avg_cvss,
        MAX(cvss_score) as max_cvss
      FROM vulnerabilities
    `);
    res.json(rows[0]);
  } catch(e) { next(e); }
});

app.get('/api/vulns/top', async (req, res, next) => {
  try {
    const limit = Math.min(50, Math.max(1, parseInt(req.query.limit || '15')));
    const { rows } = await db.query(`
      SELECT cve_id, vendor, product, description, severity, cvss_score,
             exploited, kev, published_at, source,
             epss_score, epss_percentile,
             has_exploit_db, has_metasploit_module, has_public_poc
      FROM vulnerabilities
      WHERE kev=true OR exploited=true OR severity='CRITICAL'
      ORDER BY cvss_score DESC NULLS LAST, kev DESC, exploited DESC
      LIMIT $1`, [limit]);
    res.json(rows);
  } catch(e) { next(e); }
});

// Top "actually act on this" — composite of KEV, public exploit, severity, EPSS.
app.get('/api/vulns/priority', async (req, res, next) => {
  try {
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '25')));
    const { rows } = await db.query(`
      SELECT cve_id, vendor, product, description, severity, cvss_score,
             kev, published_at, added_to_kev, source,
             epss_score, epss_percentile,
             has_exploit_db, has_metasploit_module, has_public_poc,
             ${priorityScore()} AS priority_score
      FROM vulnerabilities
      WHERE severity IN ('CRITICAL','HIGH')
        AND (kev = true OR has_public_poc = true OR epss_percentile > 0.9)
      ORDER BY priority_score DESC, cvss_score DESC NULLS LAST
      LIMIT $1`, [limit]);
    res.json(rows);
  } catch(e) { next(e); }
});

// CVSS vs priority — the same population ranked two ways, so you can see which CVEs
// move. Deliberately NOT filtered to the /vulns/priority candidate set: both lists must
// rank the same rows. Every CVE with a CVSS score means two full sorts (~200k rows, a
// few seconds); it is a reporting endpoint, not a dashboard one.
app.get('/api/vulns/rank-compare', async (req, res, next) => {
  try {
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '25')));
    const { rows } = await db.query(`
      WITH scored AS (
        SELECT cve_id, vendor, product, cvss_score, severity,
               epss_score, epss_percentile, kev, has_public_poc,
               has_metasploit_module, published_at,
               ${priorityScore()} AS priority_score,
               COUNT(*) OVER ()   AS population_count
        FROM vulnerabilities
        WHERE cvss_score IS NOT NULL
      ), ranked AS (
        SELECT *,
               ROW_NUMBER() OVER (ORDER BY cvss_score DESC,
                                           published_at DESC NULLS LAST,
                                           cve_id)            AS cvss_rank,
               ROW_NUMBER() OVER (ORDER BY priority_score DESC,
                                           cvss_score DESC,
                                           cve_id)            AS priority_rank
        FROM scored
      )
      SELECT cve_id, vendor, product, cvss_score, severity,
             epss_score, epss_percentile, kev, has_public_poc,
             has_metasploit_module, priority_score, published_at,
             cvss_rank::int, priority_rank::int,
             population_count::int, NOW() AS snapshot_at
      FROM ranked
      WHERE cvss_rank <= $1 OR priority_rank <= $1
      ORDER BY cvss_rank`, [limit]);

    if (!rows.length) return res.json({
      snapshot_at: new Date().toISOString(), population_count: 0,
      top_by_cvss: [], top_by_priority: [],
    });

    const { snapshot_at, population_count } = rows[0];
    const row = ({ population_count: _p, snapshot_at: _s, ...keep }) => keep;
    res.json({
      snapshot_at,
      population_count,
      top_by_cvss:     rows.filter(r => r.cvss_rank     <= limit)
                           .sort((a, b) => a.cvss_rank     - b.cvss_rank).map(row),
      top_by_priority: rows.filter(r => r.priority_rank <= limit)
                           .sort((a, b) => a.priority_rank - b.priority_rank).map(row),
    });
  } catch(e) { next(e); }
});

// Scatter — CVSS × EPSS for the actionable slice (KEV / PoC / EPSS≥5% / on-asset).
// Capped to a renderable set; sized by # of your assets affected.
app.get('/api/vulns/scatter', async (req, res, next) => {
  try {
    const limit = Math.min(5000, Math.max(10, parseInt(req.query.limit || '2500')));
    const { rows } = await db.query(`
      SELECT v.cve_id,
             v.cvss_score::float8                      AS cvss,
             v.epss_score::float8                      AS epss,
             v.epss_percentile::float8                 AS epss_pct,
             v.severity,
             v.vendor,
             v.kev,
             v.has_public_poc                          AS has_poc,
             v.has_metasploit_module                   AS has_msf,
             v.has_exploit_db                          AS has_edb,
             COALESCE(av.asset_count, 0)::int          AS asset_count
      FROM vulnerabilities v
      LEFT JOIN (
        SELECT cve_id, COUNT(DISTINCT asset_id)::int AS asset_count
        FROM asset_vulnerabilities
        GROUP BY cve_id
      ) av ON av.cve_id = v.cve_id
      WHERE v.cvss_score IS NOT NULL
        AND v.epss_score IS NOT NULL
        AND (
             v.kev = true
          OR v.has_public_poc = true
          OR v.epss_score >= 0.05
          OR av.asset_count > 0
        )
      ORDER BY (v.kev)::int DESC,
               (COALESCE(av.asset_count, 0) > 0)::int DESC,
               v.epss_score DESC NULLS LAST,
               v.cvss_score DESC NULLS LAST
      LIMIT $1`, [limit]);
    res.json({ count: rows.length, points: rows });
  } catch(e) { next(e); }
});

// Top by EPSS percentile alone — "most likely to be exploited next 30 days"
app.get('/api/vulns/epss', async (req, res, next) => {
  try {
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '25')));
    const { rows } = await db.query(`
      SELECT cve_id, vendor, product, description, severity, cvss_score,
             kev, published_at, source,
             epss_score, epss_percentile,
             has_exploit_db, has_metasploit_module, has_public_poc
      FROM vulnerabilities
      WHERE epss_score IS NOT NULL
      ORDER BY epss_score DESC NULLS LAST
      LIMIT $1`, [limit]);
    res.json(rows);
  } catch(e) { next(e); }
});

// ── Assets / Exposure ───────────────────────────────────────────────────────
app.get('/api/assets', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT a.*,
             COUNT(av.cve_id)::int                                                 AS total_cves,
             COUNT(*) FILTER (WHERE v.kev)::int                                    AS kev_count,
             COUNT(*) FILTER (WHERE v.has_public_poc)::int                         AS poc_count,
             COUNT(*) FILTER (WHERE v.severity='CRITICAL')::int                    AS critical_count,
             MAX(v.epss_score)                                                     AS max_epss
      FROM assets a
      LEFT JOIN asset_vulnerabilities av ON av.asset_id = a.id
      LEFT JOIN vulnerabilities v        ON v.cve_id    = av.cve_id
      GROUP BY a.id
      ORDER BY
        CASE a.criticality WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
        critical_count DESC, kev_count DESC, total_cves DESC`);
    res.json(rows);
  } catch(e) { next(e); }
});

app.get('/api/assets/:id', async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    const { rows: [asset] } = await db.query(`SELECT * FROM assets WHERE id=$1`, [id]);
    if (!asset) return res.status(404).json({ error: 'not found' });
    const { rows: vulns } = await db.query(`
      SELECT v.cve_id, v.severity, v.cvss_score, v.kev, v.published_at,
             v.epss_score, v.epss_percentile,
             v.has_exploit_db, v.has_metasploit_module, v.has_public_poc,
             v.description, v.vendor, v.product,
             av.match_type, av.confidence
      FROM asset_vulnerabilities av
      JOIN vulnerabilities v ON v.cve_id = av.cve_id
      WHERE av.asset_id = $1
      ORDER BY (v.kev::int*40 + v.has_public_poc::int*25 +
                CASE v.severity WHEN 'CRITICAL' THEN 25 WHEN 'HIGH' THEN 15 ELSE 0 END +
                COALESCE(v.epss_percentile,0)*10) DESC,
               v.cvss_score DESC NULLS LAST
      LIMIT 200`, [id]);
    res.json({ asset, vulnerabilities: vulns });
  } catch(e) { next(e); }
});

// SBOM import — accepts a CycloneDX JSON document and upserts each
// component as an asset. Vendor is extracted from the purl namespace
// when possible; criticality defaults to 'medium'.
//
// Body: either the raw CycloneDX object, or { sbom: <obj>, criticality?, environment? }.
const PURL_RE = /^pkg:(?<type>[^/]+)\/(?:(?<ns>[^/?#]+)\/)?(?<name>[^@?#]+)(?:@(?<version>[^?#]+))?/;

function parsePurl(purl) {
  if (typeof purl !== 'string') return {};
  const m = PURL_RE.exec(purl);
  if (!m) return {};
  const decode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
  return {
    pkgtype: m.groups.type,
    namespace: m.groups.ns ? decode(m.groups.ns) : null,
    name: decode(m.groups.name || ''),
    version: m.groups.version ? decode(m.groups.version) : null,
  };
}

app.post('/api/assets/import', writeLimiter, requireScope('assets:write'), async (req, res, next) => {
  try {
    const body = req.body || {};
    const sbom = body.sbom || body;
    if (sbom.bomFormat !== 'CycloneDX' || !Array.isArray(sbom.components)) {
      return res.status(400).json({ error: 'expected CycloneDX JSON with components[]' });
    }
    const defaultCrit = ['critical','high','medium','low'].includes(body.criticality)
      ? body.criticality : 'medium';
    const defaultEnv = typeof body.environment === 'string' ? body.environment : 'prod';

    const seen = new Set();
    const imported = [], skipped = [];
    for (const c of sbom.components) {
      const product = c.name && String(c.name).trim();
      if (!product) { skipped.push({ reason: 'no name', component: c }); continue; }
      const purl = parsePurl(c.purl);
      const version = c.version || purl.version || null;
      // Drop reverse-DNS Maven groupIds like 'org.apache.logging.log4j' —
      // they never match NVD's vendor field. Asset falls into the
      // product-only fuzzy match path, which gives correct hits.
      let vendor = purl.namespace || (c.publisher && String(c.publisher)) || null;
      if (vendor && vendor.includes('.')) vendor = null;
      const type    = c.type || (purl.pkgtype ? `${purl.pkgtype}-package` : 'library');
      const name = `${purl.pkgtype ? purl.pkgtype + ': ' : ''}${product}${version ? '@' + version : ''}`;
      if (seen.has(name)) { skipped.push({ reason: 'duplicate in sbom', name }); continue; }
      seen.add(name);
      try {
        const r = await db.query(`
          INSERT INTO assets (name, type, vendor, product, version, criticality, environment)
          VALUES ($1,$2,$3,$4,$5,$6,$7)
          ON CONFLICT (name) DO UPDATE SET
            type        = EXCLUDED.type,
            vendor      = EXCLUDED.vendor,
            product     = EXCLUDED.product,
            version     = EXCLUDED.version,
            criticality = EXCLUDED.criticality,
            environment = EXCLUDED.environment,
            updated_at  = NOW()
          RETURNING id`,
          [name.slice(0, 200), type, vendor, product.slice(0, 200),
           version, defaultCrit, defaultEnv]);
        imported.push({ id: r.rows[0].id, name });
      } catch (e) {
        skipped.push({ reason: e.message, name });
      }
    }
    res.json({
      imported: imported.length,
      skipped: skipped.length,
      total: sbom.components.length,
      errors: skipped.slice(0, 20),
    });
  } catch(e) { next(e); }
});

app.post('/api/assets', writeLimiter, requireScope('assets:write'), async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.name || !b.product) return res.status(400).json({ error: 'name and product required' });
    const crit = ['critical','high','medium','low'].includes(b.criticality) ? b.criticality : 'medium';
    const { rows } = await db.query(`
      INSERT INTO assets (name, type, vendor, product, version, criticality, environment, owner, notes)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [String(b.name).slice(0,200),
       typeof b.type === 'string' ? b.type : null,
       typeof b.vendor === 'string' ? b.vendor : null,
       String(b.product).slice(0,200),
       typeof b.version === 'string' ? b.version : null,
       crit,
       typeof b.environment === 'string' ? b.environment : null,
       typeof b.owner === 'string' ? b.owner : null,
       typeof b.notes === 'string' ? b.notes : null]);
    res.status(201).json(rows[0]);
  } catch(e) { next(e); }
});

app.delete('/api/assets/:id', writeLimiter, requireScope('assets:write'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    await db.query(`DELETE FROM assets WHERE id=$1`, [id]);
    res.json({ ok: true });
  } catch(e) { next(e); }
});

// Cross-cut "exposure" view — vulnerabilities affecting your assets, prioritized.
app.get('/api/exposure', async (req, res, next) => {
  try {
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit || '50')));
    const { rows } = await db.query(`
      SELECT v.cve_id, v.severity, v.cvss_score, v.kev, v.published_at,
             v.epss_score, v.epss_percentile,
             v.has_exploit_db, v.has_metasploit_module, v.has_public_poc,
             v.description, v.vendor, v.product,
             ARRAY_AGG(DISTINCT a.name)               AS asset_names,
             MAX(CASE a.criticality WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                                    WHEN 'medium' THEN 2 ELSE 1 END) AS asset_crit_rank,
             ${priorityScore('v.')}                   AS priority_score
      FROM vulnerabilities v
      JOIN asset_vulnerabilities av ON av.cve_id = v.cve_id
      JOIN assets a                 ON a.id      = av.asset_id
      GROUP BY v.cve_id, v.severity, v.cvss_score, v.kev, v.published_at,
               v.epss_score, v.epss_percentile,
               v.has_exploit_db, v.has_metasploit_module, v.has_public_poc,
               v.description, v.vendor, v.product
      ORDER BY priority_score DESC, asset_crit_rank DESC, v.cvss_score DESC NULLS LAST
      LIMIT $1`, [limit]);
    res.json(rows);
  } catch(e) { next(e); }
});

app.get('/api/exposure/stats', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT
        (SELECT COUNT(*) FROM assets)                                                  AS total_assets,
        (SELECT COUNT(DISTINCT asset_id) FROM asset_vulnerabilities)                   AS exposed_assets,
        (SELECT COUNT(DISTINCT cve_id)   FROM asset_vulnerabilities)                   AS exposing_cves,
        (SELECT COUNT(DISTINCT av.cve_id)
           FROM asset_vulnerabilities av
           JOIN vulnerabilities v ON v.cve_id = av.cve_id
           WHERE v.kev = true)                                                         AS exposed_kev,
        (SELECT COUNT(DISTINCT av.cve_id)
           FROM asset_vulnerabilities av
           JOIN vulnerabilities v ON v.cve_id = av.cve_id
           WHERE v.has_public_poc = true AND v.severity IN ('CRITICAL','HIGH'))        AS exposed_high_poc
    `);
    res.json(rows[0]);
  } catch(e) { next(e); }
});

// ── CWE — weakness type drill-down ──────────────────────────────────────────
app.get('/api/cwe/top', async (req, res, next) => {
  try {
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '20')));
    const { rows } = await db.query(`
      SELECT c.id, c.name, c.abstraction,
             COUNT(*)::int AS cve_count,
             COUNT(*) FILTER (WHERE v.has_public_poc)::int  AS cve_with_poc,
             COUNT(*) FILTER (WHERE v.kev)::int             AS cve_kev
      FROM vulnerabilities v, unnest(v.cwe_ids) AS cid
      JOIN cwe c ON c.id = cid
      GROUP BY c.id, c.name, c.abstraction
      ORDER BY cve_count DESC
      LIMIT $1`, [limit]);
    res.json(rows);
  } catch(e) { next(e); }
});

app.get('/api/cwe/:id', async (req, res, next) => {
  try {
    const id = req.params.id.toUpperCase();
    if (!/^CWE-\d+$/.test(id)) return res.status(400).json({ error: 'invalid cwe id' });
    const { rows: [cwe] } = await db.query(`SELECT * FROM cwe WHERE id=$1`, [id]);
    if (!cwe) return res.status(404).json({ error: 'not found' });
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit || '50')));
    const { rows: vulns } = await db.query(`
      SELECT v.cve_id, v.severity, v.cvss_score, v.kev, v.published_at,
             v.epss_score, v.epss_percentile,
             v.has_exploit_db, v.has_metasploit_module, v.has_public_poc,
             v.vendor, v.product
      FROM vulnerabilities v
      WHERE $1 = ANY(v.cwe_ids)
      ORDER BY (v.kev::int*40 + v.has_public_poc::int*25 +
                CASE v.severity WHEN 'CRITICAL' THEN 25 WHEN 'HIGH' THEN 15 ELSE 0 END +
                COALESCE(v.epss_percentile,0)*10) DESC,
               v.cvss_score DESC NULLS LAST
      LIMIT $2`, [id, limit]);
    res.json({ cwe, vulnerabilities: vulns });
  } catch(e) { next(e); }
});

// IP classification (AbuseIPDB primary; GreyNoise rows can also live here).
app.get('/api/ip/stats', async (req, res, next) => {
  try {
    const { source } = req.query;
    const params = [];
    let where = '';
    if (typeof source === 'string') { params.push(source); where = `WHERE source = $${params.length}`; }
    const { rows } = await db.query(`
      SELECT
        COUNT(*)::int                                              AS total_classified,
        COUNT(*) FILTER (WHERE classification='malicious')::int    AS malicious,
        COUNT(*) FILTER (WHERE classification='suspicious')::int   AS suspicious,
        COUNT(*) FILTER (WHERE classification='benign')::int       AS benign,
        COUNT(*) FILTER (WHERE classification='unknown')::int      AS unknown,
        AVG(score) FILTER (WHERE score IS NOT NULL)::numeric(5,1)  AS avg_score,
        MAX(score)::int                                            AS max_score
      FROM ip_classifications ${where}`, params);
    res.json(rows[0]);
  } catch(e) { next(e); }
});

app.get('/api/ip/top', async (req, res, next) => {
  try {
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '20')));
    const { rows } = await db.query(`
      SELECT ip, source, classification, score, country_code, isp,
             total_reports, last_seen, fetched_at
      FROM ip_classifications
      WHERE classification IN ('malicious','suspicious')
      ORDER BY score DESC NULLS LAST, total_reports DESC NULLS LAST
      LIMIT $1`, [limit]);
    res.json(rows);
  } catch(e) { next(e); }
});

// ---------------------------------------------------------------------------
// Attack map. Two deliberately distinct layers, because they mean different
// things and merging them would overstate what we actually observe:
//   origins  — geolocated MALWARE SAMPLE origins (MalwareBazaar origin_country).
//              High volume, but it is "where samples came from", not an attack.
//   strikes  — honeypot hits: real, unsolicited traffic against our own infra.
//              Low volume, high signal. These are the animated arcs.
// Nothing here is inferred or geolocated at request time; both sources ship
// their own country code.
// ---------------------------------------------------------------------------
const MAP_WINDOWS = { '24h': '24 hours', '7d': '7 days', '30d': '30 days', '90d': '90 days' };

app.get('/api/attackmap', async (req, res, next) => {
  try {
    const win = MAP_WINDOWS[req.query.window] ? req.query.window : '7d';
    const interval = MAP_WINDOWS[win];
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit || '60')));

    const [origins, strikes, recent, totals, families, filetypes] = await Promise.all([
      db.query(`
        SELECT UPPER(raw->>'origin_country') AS cc, COUNT(*)::int AS count
        FROM intel_feed
        WHERE source = 'MalwareBazaar'
          AND raw->>'origin_country' IS NOT NULL
          AND raw->>'origin_country' <> ''
          AND occurred_at > NOW() - $1::interval
        GROUP BY 1 ORDER BY 2 DESC`, [interval]),
      db.query(`
        SELECT UPPER(geo_country) AS cc, geo_city, src_ip, token_type,
               triggered_at, user_agent
        FROM honeypot_hits
        WHERE geo_country IS NOT NULL
          AND triggered_at > NOW() - $1::interval
        ORDER BY triggered_at DESC
        LIMIT $2`, [interval, limit]),
      db.query(`
        SELECT UPPER(raw->>'origin_country') AS cc, title, source, occurred_at,
               raw->>'signature' AS signature, raw->>'file_type' AS file_type
        FROM intel_feed
        WHERE source = 'MalwareBazaar'
          AND raw->>'origin_country' IS NOT NULL
          AND occurred_at > NOW() - $1::interval
        ORDER BY occurred_at DESC
        LIMIT $2`, [interval, limit]),
      db.query(`
        SELECT
          (SELECT COUNT(*)::int FROM intel_feed
            WHERE source='MalwareBazaar' AND raw->>'origin_country' IS NOT NULL
              AND occurred_at > NOW() - $1::interval)                        AS sample_events,
          (SELECT COUNT(DISTINCT UPPER(raw->>'origin_country'))::int FROM intel_feed
            WHERE source='MalwareBazaar' AND raw->>'origin_country' IS NOT NULL
              AND occurred_at > NOW() - $1::interval)                        AS sample_countries,
          (SELECT COUNT(*)::int FROM honeypot_hits
            WHERE triggered_at > NOW() - $1::interval)                       AS strike_events,
          (SELECT COUNT(*)::int FROM intel_feed
            WHERE occurred_at > NOW() - $1::interval)                        AS feed_events,
          (SELECT COUNT(*)::int FROM intel_feed
            WHERE source='MalwareBazaar' AND raw->>'origin_country' IS NOT NULL
              AND occurred_at > NOW() - interval '24 hours')                   AS sightings_24h`,
        [interval]),
      db.query(`
        SELECT NULLIF(raw->>'signature','') AS name, COUNT(*)::int AS count
        FROM intel_feed
        WHERE source = 'MalwareBazaar'
          AND NULLIF(raw->>'signature','') IS NOT NULL
          AND occurred_at > NOW() - $1::interval
        GROUP BY 1 ORDER BY 2 DESC LIMIT 12`, [interval]),
      db.query(`
        SELECT LOWER(NULLIF(raw->>'file_type','')) AS name, COUNT(*)::int AS count
        FROM intel_feed
        WHERE source = 'MalwareBazaar'
          AND NULLIF(raw->>'file_type','') IS NOT NULL
          AND occurred_at > NOW() - $1::interval
        GROUP BY 1 ORDER BY 2 DESC LIMIT 12`, [interval]),
    ]);

    res.json({
      window: win,
      generated_at: new Date().toISOString(),
      totals: totals.rows[0],
      origins: origins.rows,
      strikes: strikes.rows,
      recent: recent.rows,
      families: families.rows,
      filetypes: filetypes.rows,
    });
  } catch(e) { next(e); }
});

app.get('/api/exploits/stats', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT
        COUNT(*) FILTER (WHERE has_exploit_db) AS exploit_db_count,
        COUNT(*) FILTER (WHERE has_metasploit_module) AS metasploit_count,
        COUNT(*) FILTER (WHERE has_public_poc) AS any_poc_count,
        COUNT(*) FILTER (WHERE has_public_poc AND kev) AS poc_and_kev,
        COUNT(*) FILTER (WHERE has_public_poc AND severity='CRITICAL') AS poc_critical,
        COUNT(*) FILTER (WHERE epss_score > 0.5) AS high_epss,
        COUNT(*) FILTER (WHERE epss_score > 0.5 AND has_public_poc) AS high_epss_with_poc
      FROM vulnerabilities`);
    res.json(rows[0]);
  } catch(e) { next(e); }
});

app.get('/api/vulns/trends', async (_, res, next) => {
  try {
    const bySev   = await db.query(`SELECT severity, COUNT(*) as count FROM vulnerabilities GROUP BY severity ORDER BY count DESC`);
    const byMonth = await db.query(`
      SELECT TO_CHAR(added_to_kev,'YYYY-MM') as month, COUNT(*) as count
      FROM vulnerabilities WHERE kev=true AND added_to_kev IS NOT NULL
      GROUP BY month ORDER BY month DESC LIMIT 12`);
    const byVendor = await db.query(`
      SELECT vendor, COUNT(*) as count FROM vulnerabilities WHERE vendor IS NOT NULL
      GROUP BY vendor ORDER BY count DESC LIMIT 10`);
    res.json({ bySeverity: bySev.rows, byMonth: byMonth.rows.reverse(), byVendor: byVendor.rows });
  } catch(e) { next(e); }
});

app.get('/api/vulns/:cve_id', async (req, res, next) => {
  try {
    const { rows } = await db.query('SELECT * FROM vulnerabilities WHERE cve_id=$1', [req.params.cve_id]);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  } catch(e) { next(e); }
});

// Aggregated detail view — CVE core + CWEs + assets + sigma + actors + patch.
app.get('/api/vulns/:cve_id/detail', async (req, res, next) => {
  try {
    const id = req.params.cve_id.toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) return res.status(400).json({ error: 'invalid cve id' });

    const { rows: [v] } = await db.query(`SELECT * FROM vulnerabilities WHERE cve_id=$1`, [id]);
    if (!v) return res.status(404).json({ error: 'not found' });

    const cwes = v.cwe_ids?.length ? (await db.query(
      `SELECT id, name, abstraction FROM cwe WHERE id = ANY($1)`, [v.cwe_ids])).rows : [];

    const assets = (await db.query(`
      SELECT a.id, a.name, a.criticality, a.environment, a.vendor, a.product, a.version,
             av.match_type, av.confidence
      FROM asset_vulnerabilities av
      JOIN assets a ON a.id = av.asset_id
      WHERE av.cve_id = $1
      ORDER BY CASE a.criticality WHEN 'critical' THEN 1 WHEN 'high' THEN 2
                                  WHEN 'medium' THEN 3 ELSE 4 END`, [id])).rows;

    const sigma = v.technique_ids?.length ? (await db.query(`
      SELECT sr.id, sr.title, sr.level, sr.status, sr.file_path,
             ARRAY_AGG(DISTINCT srt.technique_id) AS via_techniques
      FROM sigma_rule_techniques srt
      JOIN sigma_rules sr ON sr.id = srt.rule_id
      WHERE srt.technique_id = ANY($1)
      GROUP BY sr.id, sr.title, sr.level, sr.status, sr.file_path
      ORDER BY CASE sr.level WHEN 'critical' THEN 1 WHEN 'high' THEN 2
                             WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END
      LIMIT 50`, [v.technique_ids])).rows : [];

    const actors = v.technique_ids?.length ? (await db.query(`
      SELECT DISTINCT ta.id, ta.name, ta.aliases, ta.motivation, ta.origin,
             ta.last_seen, COUNT(DISTINCT at.technique_id) AS shared_techniques
      FROM threat_actors ta
      JOIN actor_techniques at ON at.actor_stix_id = ta.raw->>'id'
      WHERE at.technique_id = ANY($1)
      GROUP BY ta.id, ta.name, ta.aliases, ta.motivation, ta.origin, ta.last_seen
      ORDER BY shared_techniques DESC, ta.name LIMIT 25`, [v.technique_ids])).rows : [];

    const techniques = v.technique_ids?.length ? (await db.query(`
      SELECT technique_id, name, tactic, url FROM mitre_techniques
      WHERE technique_id = ANY($1) ORDER BY technique_id`, [v.technique_ids])).rows : [];

    // Cited attribution: a claim someone published that MITRE cites, with a reference.
    // Deliberately separate from the two technique-inferred lists below, which say only
    // "this actor is documented using a technique this CVE involves" and average ~45
    // actors per CVE. Conflating the two is how a shared-technique match gets written up
    // as attribution.
    const { rows: cited } = await db.query(`
      SELECT actor_name,
             MIN(source)                                        AS source,
             MIN(confidence)                                    AS confidence,
             MIN(first_seen)                                    AS first_seen,
             ARRAY_AGG(DISTINCT evidence_type)                  AS evidence_types,
             ARRAY_AGG(DISTINCT reference_url)
               FILTER (WHERE reference_url IS NOT NULL)         AS references
      FROM actor_cves
      WHERE cve_id = $1
      GROUP BY actor_name
      ORDER BY actor_name`, [id]);

    const patch = (await db.query(
      `SELECT * FROM patch_tracker WHERE cve_id=$1 ORDER BY created_at DESC`, [id])).rows;

    const { rows: ipps } = await db.query(`
      SELECT ip, classification, score, country_code, isp, total_reports, source, fetched_at
      FROM ip_classifications
      WHERE raw->>'cve' ILIKE $1 LIMIT 25`, [`%${id}%`]);

    res.json({
      vulnerability: v,
      cwes,
      techniques,
      sigmaRules: sigma,
      citedAttribution: cited,
      // Same rows as before, with the basis spelled out so a consumer cannot read
      // them as attribution. `linked_actors` on the vulnerability itself is the same
      // kind of inference, by via_techniques.
      threatActors: actors.map(a => ({ ...a, attributed: false,
                                       basis: 'shared ATT&CK technique, not attribution' })),
      assets,
      patchTracker: patch,
      ipClassifications: ipps,
    });
  } catch(e) { next(e); }
});

// ── Threat Actors ─────────────────────────────────────────────────────────────
app.get('/api/actors', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    const params = [];
    let where = '';
    if (q) {
      // Word boundaries, not a bare substring: searching "artex" must not
      // match "heartex". escapeRe keeps a user's regex metacharacters literal.
      params.push(`\\m${escapeRe(q)}`);
      where = `WHERE ta.name ~* $1 OR coalesce(ta.description,'') ~* $1
               OR coalesce(ta.aliases::text,'') ~* $1`;
    }
    const { rows } = await db.query(`
      SELECT ta.*,
        COUNT(at.technique_id)::int AS technique_count
      FROM threat_actors ta
      LEFT JOIN actor_techniques at ON (ta.raw->>'id') = at.actor_stix_id
      ${where}
      GROUP BY ta.id ORDER BY ta.name`, params);
    res.json(rows);
  } catch(e) { next(e); }
});

// Aggregated detail for a single threat actor — TTPs, related KEVs via
// shared techniques, recent OTX pulses naming the actor or its aliases.
app.get('/api/actors/:id/detail', async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });

    const { rows: [actor] } = await db.query(
      `SELECT *, raw->>'id' AS stix_id FROM threat_actors WHERE id=$1`, [id]);
    if (!actor) return res.status(404).json({ error: 'not found' });

    const techniques = (await db.query(`
      SELECT t.technique_id, t.name, t.tactic, t.url
      FROM actor_techniques at
      JOIN mitre_techniques t ON t.technique_id = at.technique_id
      WHERE at.actor_stix_id = $1
      ORDER BY t.technique_id`, [actor.stix_id])).rows;

    const technique_ids = techniques.map(t => t.technique_id);

    // Tactic coverage histogram
    const tacticCount = {};
    for (const t of techniques) for (const tac of (t.tactic || [])) tacticCount[tac] = (tacticCount[tac] || 0) + 1;

    // Related vulnerabilities: those whose technique_ids overlap this actor's TTPs
    const relatedVulns = technique_ids.length ? (await db.query(`
      SELECT cve_id, severity, cvss_score, kev, has_public_poc, has_metasploit_module,
             epss_score, epss_percentile, vendor, product
      FROM vulnerabilities
      WHERE technique_ids && $1::text[]
        AND (kev = true OR severity IN ('CRITICAL','HIGH'))
      ORDER BY (kev::int*40 + has_public_poc::int*25 +
                CASE severity WHEN 'CRITICAL' THEN 25 WHEN 'HIGH' THEN 15 ELSE 0 END +
                COALESCE(epss_percentile,0)*10) DESC
      LIMIT 30`, [technique_ids])).rows : [];

    // Sigma rules that detect this actor's techniques
    const sigmaCount = technique_ids.length ? (await db.query(
      `SELECT COUNT(DISTINCT rule_id)::int AS n FROM sigma_rule_techniques
       WHERE technique_id = ANY($1)`, [technique_ids])).rows[0].n : 0;

    // Recent intel mentions: name match in title/description, or in tags
    const aliases = [actor.name, ...(actor.aliases || [])].filter(Boolean);
    const mentions = aliases.length ? (await db.query(`
      SELECT id, type, source, title, severity, occurred_at, tags
      FROM intel_feed
      WHERE EXISTS (
        SELECT 1 FROM unnest($1::text[]) alias
        WHERE title ILIKE '%' || alias || '%'
           OR description ILIKE '%' || alias || '%'
           OR alias = ANY(tags)
      )
      ORDER BY occurred_at DESC NULLS LAST
      LIMIT 25`, [aliases])).rows : [];

    res.json({
      actor,
      techniques,
      tacticCount,
      relatedVulns,
      sigmaRuleCount: sigmaCount,
      intelMentions: mentions,
    });
  } catch(e) { next(e); }
});

app.get('/api/actors/detail', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT id, name, aliases, motivation, origin, description, first_seen, last_seen, source
      FROM threat_actors ORDER BY name`);
    res.json(rows.map(a => ({
      ...a,
      activity: a.last_seen && new Date(a.last_seen) > new Date(Date.now()-90*864e5) ? 'HIGH' :
                a.last_seen && new Date(a.last_seen) > new Date(Date.now()-365*864e5) ? 'MEDIUM' : 'LOW'
    })));
  } catch(e) { next(e); }
});

// ── Tooling ───────────────────────────────────────────────────────────────────
// Offensive tooling as its own entity. Two populations share the table and the
// `source` column tells them apart: 'mitre-attack' rows are authoritative and
// years behind, 'watchlist' rows are the emerging frameworks we are tracking now.
app.get('/api/tooling', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    const conditions = [], params = [];

    if (q) {
      // Word boundary, not a bare substring, for the same reason /api/actors
      // uses one: "cairn" must not match cairnwood.cc.
      params.push(`\\m${escapeRe(q)}`);
      conditions.push(`(t.name ~* $${params.length}
                        OR coalesce(t.description,'') ~* $${params.length}
                        OR coalesce(t.aliases::text,'') ~* $${params.length}
                        OR coalesce(t.attack_id,'') ~* $${params.length})`);
    }
    if (req.query.watched === '1') conditions.push('t.watched = TRUE');
    if (req.query.kind)   { params.push(String(req.query.kind));   conditions.push(`t.kind = $${params.length}`); }
    if (req.query.source) { params.push(String(req.query.source)); conditions.push(`t.source = $${params.length}`); }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
    const { rows } = await db.query(`
      SELECT t.id, t.name, t.aliases, t.kind, t.description, t.platforms,
             t.attack_id, t.source, t.watched, t.first_seen, t.last_seen,
             t.feed_count, t.reference_url,
             COUNT(DISTINCT tt.technique_id)::int AS technique_count,
             COUNT(DISTINCT ta.actor_name) FILTER (WHERE ta.confidence = 'attributed')::int  AS actor_count,
             COUNT(DISTINCT ta.actor_name) FILTER (WHERE ta.confidence = 'co-mention')::int AS comention_count
      FROM tooling t
      -- The EXISTS keeps this count equal to what the detail page lists, which
      -- inner-joins mitre_techniques and so drops techniques ATT&CK has retired.
      LEFT JOIN tooling_techniques tt ON tt.tool_stix_id = t.stix_id
           AND EXISTS (SELECT 1 FROM mitre_techniques mt WHERE mt.technique_id = tt.technique_id)
      LEFT JOIN tooling_actors     ta ON ta.tool_name    = t.name
      ${where}
      GROUP BY t.id
      ORDER BY t.watched DESC, t.last_seen DESC NULLS LAST, t.name`, params);
    res.json(rows);
  } catch(e) { next(e); }
});

app.get('/api/tooling/:id/detail', async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });

    const { rows: [tool] } = await db.query(`SELECT * FROM tooling WHERE id=$1`, [id]);
    if (!tool) return res.status(404).json({ error: 'not found' });

    // Only ATT&CK-sourced rows have a stix_id, so only they can have techniques.
    const techniques = tool.stix_id ? (await db.query(`
      SELECT t.technique_id, t.name, t.tactic, t.url
      FROM tooling_techniques tt
      JOIN mitre_techniques t ON t.technique_id = tt.technique_id
      WHERE tt.tool_stix_id = $1
      ORDER BY t.technique_id`, [tool.stix_id])).rows : [];

    const technique_ids = techniques.map(t => t.technique_id);

    const tacticCount = {};
    for (const t of techniques) for (const tac of (t.tactic || [])) tacticCount[tac] = (tacticCount[tac] || 0) + 1;

    // Actor links. The join to threat_actors is a LEFT join on purpose: the feed
    // names actors the ATT&CK-only registry does not have (Storm-0940, VAPOR
    // PANDA), and dropping them would hide exactly the attribution we added this
    // table for. actor_id is null for those, so the UI just does not link them.
    const actors = (await db.query(`
      SELECT ta.actor_name, ta.confidence, ta.source, ta.evidence_type,
             ta.reference_url, ta.first_seen, ac.id AS actor_id
      FROM tooling_actors ta
      LEFT JOIN threat_actors ac ON ac.name = ta.actor_name
      WHERE ta.tool_name = $1
      ORDER BY (ta.confidence = 'attributed') DESC, ta.actor_name`, [tool.name])).rows;

    // Vulnerabilities sharing this tool's TTPs. Inference, like the actor-detail
    // version: shared technique, not a cited pairing.
    const relatedVulns = technique_ids.length ? (await db.query(`
      SELECT cve_id, severity, cvss_score, kev, has_public_poc, has_metasploit_module,
             epss_score, epss_percentile, vendor, product
      FROM vulnerabilities
      WHERE technique_ids && $1::text[]
        AND (kev = true OR severity IN ('CRITICAL','HIGH'))
      ORDER BY (kev::int*40 + has_public_poc::int*25 +
                CASE severity WHEN 'CRITICAL' THEN 25 WHEN 'HIGH' THEN 15 ELSE 0 END +
                COALESCE(epss_percentile,0)*10) DESC
      LIMIT 30`, [technique_ids])).rows : [];

    const sigmaRuleCount = technique_ids.length ? (await db.query(
      `SELECT COUNT(DISTINCT rule_id)::int AS n FROM sigma_rule_techniques
       WHERE technique_id = ANY($1)`, [technique_ids])).rows[0].n : 0;

    // feed_pattern is written by tooling_ingest.py, so the mentions listed here
    // are the same rows its feed_count counted.
    const intelMentions = tool.feed_pattern ? (await db.query(`
      SELECT id, type, source, title, severity, occurred_at, tags
      FROM intel_feed
      WHERE title ~* $1 OR coalesce(description,'') ~* $1
      ORDER BY occurred_at DESC NULLS LAST
      LIMIT 40`, [tool.feed_pattern])).rows : [];

    res.json({ tool, techniques, tacticCount, actors, relatedVulns, sigmaRuleCount, intelMentions });
  } catch(e) { next(e); }
});

// ── Incidents ─────────────────────────────────────────────────────────────────
app.get('/api/incidents', async (req, res, next) => {
  try {
    const { severity, status, type } = req.query;
    const limit = Math.min(500, Math.max(1, parseInt(req.query.limit || '100')));
    const conditions = [], params = [];
    if (severity && SEVERITIES.has(String(severity).toUpperCase())) {
      params.push(String(severity).toUpperCase()); conditions.push(`severity=$${params.length}`);
    }
    if (status && INC_STATUS.has(String(status))) {
      params.push(status); conditions.push(`status=$${params.length}`);
    }
    if (type && INC_TYPE.has(String(type))) {
      params.push(type); conditions.push(`type=$${params.length}`);
    }
    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
    params.push(limit);
    const { rows } = await db.query(`SELECT * FROM incidents ${where} ORDER BY occurred_at DESC NULLS LAST LIMIT $${params.length}`, params);
    const stats = await db.query(`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE severity='CRITICAL')::int AS critical,
        COUNT(*) FILTER (WHERE severity='HIGH')::int AS high,
        COUNT(*) FILTER (WHERE status='open')::int AS open,
        COUNT(*) FILTER (WHERE status='resolved' OR resolved_at IS NOT NULL)::int AS resolved
      FROM incidents`);
    res.json({ data: rows, stats: stats.rows[0], total: rows.length });
  } catch(e) { next(e); }
});

app.get('/api/incidents/:id', async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    const { rows } = await db.query('SELECT * FROM incidents WHERE id=$1', [id]);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  } catch(e) { next(e); }
});

app.post('/api/incidents', writeLimiter, requireScope('incidents:write'), async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.title || typeof b.title !== 'string') return res.status(400).json({ error: 'title required' });

    const severity = b.severity ? String(b.severity).toUpperCase() : 'MEDIUM';
    if (!SEVERITIES.has(severity)) return res.status(400).json({ error: 'invalid severity' });
    const type   = b.type   && INC_TYPE.has(b.type)     ? b.type   : 'incident';
    const status = b.status && INC_STATUS.has(b.status) ? b.status : 'open';

    const { rows } = await db.query(`
      INSERT INTO incidents (title, summary, severity, type, status, cves, actors,
        source_url, source, notes, affected_systems, mitre_techniques, occurred_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
      [
        b.title.slice(0, 500),
        typeof b.summary === 'string' ? b.summary : null,
        severity, type, status,
        asStringArray(b.cves)             || [],
        asStringArray(b.actors)           || [],
        typeof b.source_url === 'string' ? b.source_url : null,
        typeof b.source === 'string'     ? b.source     : null,
        typeof b.notes === 'string'      ? b.notes      : null,
        asStringArray(b.affected_systems) || [],
        asStringArray(b.mitre_techniques) || [],
        b.occurred_at || new Date().toISOString(),
      ]);
    res.status(201).json(rows[0]);
  } catch(e) { next(e); }
});

app.put('/api/incidents/:id', writeLimiter, requireScope('incidents:write'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });

    const b = req.body || {};
    const updates = [], params = [id];
    const set = (col, value) => { params.push(value); updates.push(`${col}=$${params.length}`); };

    if (typeof b.title === 'string')    set('title', b.title.slice(0, 500));
    if (typeof b.summary === 'string')  set('summary', b.summary);
    if (b.severity !== undefined) {
      const s = String(b.severity).toUpperCase();
      if (!SEVERITIES.has(s)) return res.status(400).json({ error: 'invalid severity' });
      set('severity', s);
    }
    if (b.type !== undefined) {
      if (!INC_TYPE.has(b.type)) return res.status(400).json({ error: 'invalid type' });
      set('type', b.type);
    }
    if (b.status !== undefined) {
      if (!INC_STATUS.has(b.status)) return res.status(400).json({ error: 'invalid status' });
      set('status', b.status);
    }
    if (typeof b.notes === 'string')      set('notes', b.notes);
    if (asStringArray(b.cves))            set('cves',             asStringArray(b.cves));
    if (asStringArray(b.actors))          set('actors',           asStringArray(b.actors));
    if (typeof b.source_url === 'string') set('source_url', b.source_url);
    if (typeof b.source === 'string')     set('source', b.source);
    if (asStringArray(b.affected_systems)) set('affected_systems', asStringArray(b.affected_systems));
    if (asStringArray(b.mitre_techniques)) set('mitre_techniques', asStringArray(b.mitre_techniques));
    if (b.occurred_at)                    set('occurred_at', b.occurred_at);
    if (b.resolved_at)                    set('resolved_at', b.resolved_at);

    if (updates.length === 1) return res.status(400).json({ error: 'no fields to update' });
    const { rows } = await db.query(
      `UPDATE incidents SET ${updates.join(',')} WHERE id=$1 RETURNING *`, params);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  } catch(e) { next(e); }
});

// ── Intel Feed ────────────────────────────────────────────────────────────────
app.get('/api/feed', async (req, res, next) => {
  try {
    const limit = Math.min(500, Math.max(1, parseInt(req.query.limit || '50')));
    const { type, source, severity } = req.query;
    const conditions = [];
    const params = [limit];
    if (typeof type === 'string')                                   { params.push(type);     conditions.push(`type=$${params.length}`); }
    if (typeof source === 'string')                                 { params.push(source);   conditions.push(`source=$${params.length}`); }
    if (severity && SEVERITIES.has(String(severity).toUpperCase())) { params.push(String(severity).toUpperCase()); conditions.push(`severity=$${params.length}`); }
    const where = conditions.length ? 'WHERE ' + conditions.join(' AND ') : '';
    const { rows } = await db.query(
      `SELECT id,type,ref_id,title,description,severity,tags,source,occurred_at,tlp
       FROM intel_feed ${where} ORDER BY occurred_at DESC NULLS LAST LIMIT $1`, params);
    res.json(rows);
  } catch(e) { next(e); }
});

// ── IOC Stats ─────────────────────────────────────────────────────────────────
app.get('/api/ioc/stats', async (_, res, next) => {
  try {
    const byType   = await db.query(`SELECT type, COUNT(*) as count FROM intel_feed GROUP BY type ORDER BY count DESC LIMIT 10`);
    const bySev    = await db.query(`SELECT severity, COUNT(*) as count FROM intel_feed GROUP BY severity ORDER BY count DESC`);
    const bySource = await db.query(`SELECT source, COUNT(*) as count FROM intel_feed GROUP BY source ORDER BY count DESC LIMIT 10`);
    const byDay    = await db.query(`
      SELECT DATE(occurred_at) as day, COUNT(*) as count
      FROM intel_feed WHERE occurred_at > NOW()-INTERVAL '30 days' AND occurred_at IS NOT NULL
      GROUP BY day ORDER BY day ASC`);
    const today    = await db.query(`SELECT COUNT(*) as count FROM intel_feed WHERE occurred_at > NOW()-INTERVAL '24 hours'`);
    res.json({
      byType: byType.rows,
      bySeverity: bySev.rows,
      bySource: bySource.rows,
      byDay: byDay.rows,
      todayCount: today.rows[0].count
    });
  } catch(e) { next(e); }
});

// ── Feed Health ───────────────────────────────────────────────────────────────
// Status is driven by feed_runs (did we successfully fetch?), not by
// intel_feed activity (did the source publish new IOCs?). Slow-moving feeds
// like Spamhaus DROP and SSLBL otherwise look stale even when healthy.
//
// FULL OUTER JOIN so enrichers that don't write to intel_feed (EPSS,
// Exploit Availability, MITRE CWE, Sigma, Asset Matcher, AbuseIPDB,
// GreyNoise) still surface here.
app.get('/api/feed/health', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      WITH latest_run AS (
        SELECT DISTINCT ON (source)
               source, finished_at, status, new_rows, fetched_rows, error
        FROM feed_runs
        ORDER BY source, finished_at DESC
      ),
      feed_agg AS (
        SELECT source,
               COUNT(*)::int                                                       AS total,
               MAX(occurred_at)                                                    AS last_ioc_at,
               COUNT(*) FILTER (WHERE occurred_at > NOW()-INTERVAL '24 hours')::int AS last_24h,
               COUNT(*) FILTER (WHERE severity IN ('HIGH','CRITICAL'))::int        AS high_sev
        FROM intel_feed GROUP BY source
      )
      SELECT COALESCE(lr.source, fa.source)        AS source,
             COALESCE(fa.total, 0)                 AS total,
             fa.last_ioc_at,
             COALESCE(fa.last_24h, 0)              AS last_24h,
             COALESCE(fa.high_sev, 0)              AS high_sev,
             lr.finished_at                        AS last_run_at,
             lr.status                             AS last_run_status,
             lr.new_rows                           AS last_run_new,
             lr.fetched_rows                       AS last_run_fetched,
             lr.error                              AS last_run_error
      FROM latest_run lr
      FULL OUTER JOIN feed_agg fa ON fa.source = lr.source
      ORDER BY total DESC, last_run_at DESC NULLS LAST`);

    const HEALTHY_MIN = 2  * 60 * 60 * 1000;   // 2h
    const STALE_MIN   = 24 * 60 * 60 * 1000;   // 24h

    res.json(rows.map(r => {
      let status = 'dead';
      if (r.last_run_at) {
        const age = Date.now() - new Date(r.last_run_at).getTime();
        if (r.last_run_status === 'success' && age < HEALTHY_MIN) status = 'healthy';
        else if (age < STALE_MIN) status = 'stale';
      } else if (r.last_ioc_at && new Date(r.last_ioc_at) > new Date(Date.now() - STALE_MIN)) {
        // No run record yet but recent IOCs — treat as healthy (manual sources)
        status = 'healthy';
      }
      return { ...r, status };
    }));
  } catch(e) { next(e); }
});

// ── MITRE ATT&CK ─────────────────────────────────────────────────────────────
app.get('/api/mitre/stats', async (_, res, next) => {
  try {
    // tacticCounts: dedupe across rows so a tactic shows up once even when
    // multiple techniques list it. Aggregate in a subquery.
    const tacticCounts = await db.query(`
      SELECT tactic, COUNT(*) AS technique_count FROM (
        SELECT DISTINCT technique_id, unnest(tactic) AS tactic FROM mitre_techniques
      ) t GROUP BY tactic ORDER BY technique_count DESC`);
    const topTechniques = await db.query(`
      SELECT t.technique_id, t.name, t.tactic, COUNT(at.actor_stix_id) AS actor_count
      FROM mitre_techniques t
      LEFT JOIN actor_techniques at ON at.technique_id = t.technique_id
      GROUP BY t.technique_id, t.name, t.tactic
      ORDER BY actor_count DESC LIMIT 20`);
    const tacticUsage = await db.query(`
      SELECT t_tactic AS tactic, COUNT(at.id) AS usage_count
      FROM actor_techniques at
      JOIN (SELECT technique_id, unnest(tactic) AS t_tactic FROM mitre_techniques) t
        ON t.technique_id = at.technique_id
      GROUP BY t_tactic ORDER BY usage_count DESC`);
    const totals = await db.query(`
      SELECT
        (SELECT COUNT(*) FROM mitre_techniques) AS total_techniques,
        (SELECT COUNT(*) FROM actor_techniques) AS total_relationships,
        (SELECT COUNT(DISTINCT actor_stix_id) FROM actor_techniques) AS actors_mapped`);
    res.json({ tacticCounts: tacticCounts.rows, topTechniques: topTechniques.rows, tacticUsage: tacticUsage.rows, totals: totals.rows[0] });
  } catch(e) { next(e); }
});

app.get('/api/mitre/techniques', async (req, res, next) => {
  try {
    const limit = Math.min(500, Math.max(1, parseInt(req.query.limit || '60')));
    const { tactic } = req.query;
    const params = [limit];
    const where = tactic ? `WHERE $2 = ANY(t.tactic)` : '';
    if (tactic) params.push(tactic);
    const { rows } = await db.query(`
      SELECT t.technique_id, t.name, t.tactic, t.description, t.url,
             COUNT(at.actor_stix_id) AS actor_count
      FROM mitre_techniques t
      LEFT JOIN actor_techniques at ON at.technique_id = t.technique_id
      ${where}
      GROUP BY t.technique_id, t.name, t.tactic, t.description, t.url
      ORDER BY actor_count DESC, t.technique_id
      LIMIT $1`, params);
    res.json(rows);
  } catch(e) { next(e); }
});

app.get('/api/mitre/tactic/:tactic', async (req, res, next) => {
  try {
    const tactic = req.params.tactic
      .split('-').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');

    const techniques = await db.query(`
      SELECT t.technique_id, t.name, t.tactic, t.description, t.url,
             COUNT(at.actor_stix_id) AS actor_count
      FROM mitre_techniques t
      LEFT JOIN actor_techniques at ON at.technique_id = t.technique_id
      WHERE $1 = ANY(t.tactic)
      GROUP BY t.technique_id, t.name, t.tactic, t.description, t.url
      ORDER BY actor_count DESC`, [tactic]);

    const actors = await db.query(`
      SELECT ta.name, ta.aliases, ta.motivation, ta.origin, ta.last_seen,
             COUNT(DISTINCT at.technique_id) AS technique_count
      FROM actor_techniques at
      JOIN mitre_techniques mt ON mt.technique_id = at.technique_id
      JOIN threat_actors ta ON (ta.raw->>'id') = at.actor_stix_id
      WHERE $1 = ANY(mt.tactic)
      GROUP BY ta.name, ta.aliases, ta.motivation, ta.origin, ta.last_seen
      ORDER BY technique_count DESC
      LIMIT 20`, [tactic]);

    const vulns = await db.query(`
      SELECT cve_id, vendor, product, severity, cvss_score, description, kev, exploited, published_at
      FROM vulnerabilities
      WHERE (kev = true OR exploited = true) AND severity IN ('CRITICAL','HIGH')
      ORDER BY cvss_score DESC NULLS LAST
      LIMIT 25`);

    res.json({
      tactic,
      techniques: techniques.rows,
      actors: actors.rows,
      vulns: vulns.rows,
      totals: { techniques: techniques.rows.length, actors: actors.rows.length },
    });
  } catch(e) { next(e); }
});

app.get('/api/mitre/matrix', async (_, res, next) => {
  try {
    const TACTIC_ORDER = [
      'Reconnaissance','Resource Development','Initial Access','Execution',
      'Persistence','Privilege Escalation','Defense Evasion','Credential Access',
      'Discovery','Lateral Movement','Collection','Command and Control',
      'Exfiltration','Impact',
    ];

    const { rows } = await db.query(`
      SELECT t.technique_id, t.name, t.tactic, t.url,
             COUNT(at.actor_stix_id)::int AS actor_count
      FROM mitre_techniques t
      LEFT JOIN actor_techniques at ON at.technique_id = t.technique_id
      GROUP BY t.technique_id, t.name, t.tactic, t.url
      ORDER BY t.technique_id`);

    const byTactic = {};
    for (const tac of TACTIC_ORDER) byTactic[tac] = [];

    let maxActorCount = 0;
    for (const row of rows) {
      if (row.actor_count > maxActorCount) maxActorCount = row.actor_count;
      for (const tac of (row.tactic || [])) {
        if (byTactic[tac]) byTactic[tac].push({
          technique_id: row.technique_id,
          name: row.name,
          url: row.url,
          actor_count: row.actor_count,
        });
      }
    }

    res.json({ tactics: TACTIC_ORDER, techniques: byTactic, maxActorCount, total: rows.length });
  } catch(e) { next(e); }
});

// Matrix + Sigma coverage — same shape as /api/mitre/matrix but each technique
// also carries sigma_count / sigma_high and a coverage_tier label so the UI
// can render an actor-heat view OR a detection-gap view from one fetch.
app.get('/api/mitre/coverage', async (_, res, next) => {
  try {
    const TACTIC_ORDER = [
      'Reconnaissance','Resource Development','Initial Access','Execution',
      'Persistence','Privilege Escalation','Defense Evasion','Credential Access',
      'Discovery','Lateral Movement','Collection','Command and Control',
      'Exfiltration','Impact',
    ];

    const { rows } = await db.query(`
      SELECT t.technique_id, t.name, t.tactic, t.url,
             COUNT(DISTINCT at.actor_stix_id)::int                                  AS actor_count,
             COUNT(DISTINCT srt.rule_id)::int                                       AS sigma_count,
             COUNT(DISTINCT sr.id) FILTER (WHERE sr.level IN ('high','critical'))::int AS sigma_high
      FROM mitre_techniques t
      LEFT JOIN actor_techniques     at  ON at.technique_id  = t.technique_id
      LEFT JOIN sigma_rule_techniques srt ON srt.technique_id = t.technique_id
      LEFT JOIN sigma_rules           sr  ON sr.id            = srt.rule_id
      GROUP BY t.technique_id, t.name, t.tactic, t.url
      ORDER BY t.technique_id`);

    const byTactic = {};
    for (const tac of TACTIC_ORDER) byTactic[tac] = [];

    let maxActorCount = 0, maxSigma = 0, maxGap = 0;

    for (const row of rows) {
      if (row.actor_count > maxActorCount) maxActorCount = row.actor_count;
      if (row.sigma_count > maxSigma)      maxSigma      = row.sigma_count;

      // tier: none (0 rules) | partial (1–2) | strong (3+)
      const tier = row.sigma_count === 0 ? 'none'
                 : row.sigma_count <= 2  ? 'partial'
                 : 'strong';

      // gap: high when actors are high AND rules are absent / scarce
      const gap = row.actor_count * (row.sigma_count === 0 ? 1 : 1 / (row.sigma_count + 1));
      if (gap > maxGap) maxGap = gap;

      const cell = {
        technique_id: row.technique_id,
        name:         row.name,
        url:          row.url,
        actor_count:  row.actor_count,
        sigma_count:  row.sigma_count,
        sigma_high:   row.sigma_high,
        coverage_tier: tier,
        gap_score:    Number(gap.toFixed(2)),
      };

      for (const tac of (row.tactic || [])) {
        if (byTactic[tac]) byTactic[tac].push(cell);
      }
    }

    res.json({
      tactics: TACTIC_ORDER,
      techniques: byTactic,
      maxActorCount,
      maxSigma,
      maxGap,
      total: rows.length,
    });
  } catch(e) { next(e); }
});

app.get('/api/mitre/technique/:id', async (req, res, next) => {
  try {
    const id = req.params.id.toUpperCase();
    const tech = await db.query(`
      SELECT technique_id, name, tactic, description, url
      FROM mitre_techniques WHERE technique_id = $1`, [id]);
    if (!tech.rows.length) return res.status(404).json({ error: 'not found' });

    const actors = await db.query(`
      SELECT ta.name, ta.aliases, ta.motivation, ta.origin, ta.first_seen, ta.last_seen,
             (ta.raw->>'id') AS stix_id
      FROM actor_techniques at
      JOIN threat_actors ta ON (ta.raw->>'id') = at.actor_stix_id
      WHERE at.technique_id = $1
      ORDER BY ta.name`, [id]);

    const vulns = await db.query(`
      SELECT v.cve_id, v.vendor, v.product, v.severity, v.cvss_score,
             v.description, v.published_at, v.kev, v.exploited
      FROM vulnerabilities v
      WHERE v.kev = true OR v.exploited = true
      ORDER BY v.cvss_score DESC NULLS LAST
      LIMIT 10`);

    const sigma = await db.query(`
      SELECT sr.id, sr.title, sr.level, sr.status, sr.author, sr.file_path
      FROM sigma_rule_techniques srt
      JOIN sigma_rules sr ON sr.id = srt.rule_id
      WHERE srt.technique_id = $1
      ORDER BY CASE sr.level
        WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
        WHEN 'low' THEN 4 ELSE 5 END,
        sr.title
      LIMIT 25`, [id]);

    res.json({
      technique: tech.rows[0],
      actors: actors.rows,
      relatedVulns: vulns.rows,
      sigmaRules: sigma.rows,
      sigmaRuleCount: sigma.rowCount,
    });
  } catch(e) { next(e); }
});

// Sigma overview — counts by level, top covered techniques.
app.get('/api/sigma/stats', async (_, res, next) => {
  try {
    const byLevel = await db.query(`
      SELECT COALESCE(level, 'unknown') AS level, COUNT(*)::int AS count
      FROM sigma_rules GROUP BY level ORDER BY count DESC`);
    const byStatus = await db.query(`
      SELECT COALESCE(status, 'unknown') AS status, COUNT(*)::int AS count
      FROM sigma_rules GROUP BY status ORDER BY count DESC`);
    const topCovered = await db.query(`
      SELECT mt.technique_id, mt.name, COUNT(srt.rule_id)::int AS rules
      FROM mitre_techniques mt
      JOIN sigma_rule_techniques srt ON srt.technique_id = mt.technique_id
      GROUP BY mt.technique_id, mt.name
      ORDER BY rules DESC LIMIT 15`);
    const totals = await db.query(`
      SELECT
        (SELECT COUNT(*) FROM sigma_rules)                                    AS total_rules,
        (SELECT COUNT(DISTINCT technique_id) FROM sigma_rule_techniques)      AS techniques_covered,
        (SELECT COUNT(*) FROM mitre_techniques)                               AS total_techniques`);
    res.json({
      byLevel: byLevel.rows,
      byStatus: byStatus.rows,
      topCovered: topCovered.rows,
      totals: totals.rows[0],
    });
  } catch(e) { next(e); }
});

app.get('/api/mitre/actor/:stix_id/techniques', async (req, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT t.technique_id, t.name, t.tactic, t.url
      FROM actor_techniques at
      JOIN mitre_techniques t ON t.technique_id = at.technique_id
      WHERE at.actor_stix_id = $1
      ORDER BY t.technique_id`, [req.params.stix_id]);
    res.json(rows);
  } catch(e) { next(e); }
});

// ── Patch Tracker ─────────────────────────────────────────────────────────────
app.get('/api/patch/stats', async (_, res, next) => {
  try {
    const { rows } = await db.query(`SELECT status, COUNT(*)::int AS count FROM patch_tracker GROUP BY status`);
    // Initialize every known status so the frontend never sees an undefined key.
    const stats = { pending: 0, open: 0, in_progress: 0, patched: 0, accepted_risk: 0, wont_fix: 0, total: 0 };
    for (const r of rows) {
      if (stats[r.status] === undefined) stats[r.status] = 0;
      stats[r.status] = r.count;
      stats.total += r.count;
    }
    res.json(stats);
  } catch(e) { next(e); }
});

app.get('/api/patch', async (req, res, next) => {
  try {
    const { status } = req.query;
    const where = status && PATCH_STATUS.has(String(status)) ? `WHERE p.status = $1` : '';
    const params = where ? [status] : [];
    const { rows } = await db.query(`
      SELECT p.*, v.cvss_score, v.vendor, v.product, v.kev
      FROM patch_tracker p
      LEFT JOIN vulnerabilities v ON v.cve_id = p.cve_id
      ${where}
      ORDER BY p.created_at DESC`, params);
    res.json(rows);
  } catch(e) { next(e); }
});

app.post('/api/patch', writeLimiter, requireScope('patch:write'), async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.cve_id || typeof b.cve_id !== 'string') return res.status(400).json({ error: 'cve_id required' });
    const status   = b.status   && PATCH_STATUS.has(b.status) ? b.status   : 'open';
    const priority = b.priority && PATCH_PRI.has(b.priority)  ? b.priority : 'medium';
    const { rows } = await db.query(`
      INSERT INTO patch_tracker (cve_id, status, priority, notes, assigned_to)
      VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [b.cve_id.slice(0, 50), status, priority,
       typeof b.notes === 'string' ? b.notes : '',
       typeof b.assigned_to === 'string' ? b.assigned_to.slice(0, 100) : 'Andrew']);
    res.status(201).json(rows[0]);
  } catch(e) { next(e); }
});

app.put('/api/patch/:id', writeLimiter, requireScope('patch:write'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    const { status, priority, notes, assigned_to, patched_at } = req.body || {};
    if (status   !== undefined && !PATCH_STATUS.has(status))   return res.status(400).json({ error: 'invalid status' });
    if (priority !== undefined && !PATCH_PRI.has(priority))    return res.status(400).json({ error: 'invalid priority' });
    const { rows } = await db.query(`
      UPDATE patch_tracker SET
        status = COALESCE($1, status),
        priority = COALESCE($2, priority),
        notes = COALESCE($3, notes),
        assigned_to = COALESCE($4, assigned_to),
        patched_at = COALESCE($5::timestamp, patched_at),
        updated_at = NOW()
      WHERE id = $6 RETURNING *`,
      [status || null, priority || null, notes || null,
       typeof assigned_to === 'string' ? assigned_to.slice(0, 100) : null,
       patched_at || null, id]);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  } catch(e) { next(e); }
});

app.delete('/api/patch/:id', writeLimiter, requireScope('patch:write'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    await db.query('DELETE FROM patch_tracker WHERE id=$1', [id]);
    res.json({ ok: true });
  } catch(e) { next(e); }
});

// ── Actor → KEV Cross-Reference ───────────────────────────────────────────────
const EXPLOIT_TECHS = ['T1190','T1203','T1068','T1210','T1212','T1211','T1133','T1189','T1566'];

app.get('/api/cti/actor-kev', async (_, res, next) => {
  try {
    const { rows: actors } = await db.query(`
      SELECT
        ta.id, ta.name, ta.origin, ta.motivation,
        ta.raw->>'id'                              AS stix_id,
        COUNT(DISTINCT at2.technique_id)           AS exploit_tech_count,
        ARRAY_AGG(DISTINCT at2.technique_id)       AS exploit_techs,
        COUNT(DISTINCT at3.technique_id)           AS total_tech_count
      FROM threat_actors ta
      JOIN actor_techniques at2
        ON at2.actor_stix_id = ta.raw->>'id'
        AND at2.technique_id = ANY($1)
      LEFT JOIN actor_techniques at3
        ON at3.actor_stix_id = ta.raw->>'id'
      GROUP BY ta.id, ta.name, ta.origin, ta.motivation, ta.raw->>'id'
      ORDER BY exploit_tech_count DESC, total_tech_count DESC
      LIMIT 50`, [EXPLOIT_TECHS]);

    const { rows: kevs } = await db.query(`
      SELECT cve_id, vendor, product, description, cvss_score, added_to_kev, severity
      FROM vulnerabilities
      WHERE kev = true
      ORDER BY added_to_kev DESC NULLS LAST, cvss_score DESC NULLS LAST
      LIMIT 20`);

    const { rows: techDetails } = await db.query(`
      SELECT technique_id, name, tactic
      FROM mitre_techniques
      WHERE technique_id = ANY($1)`, [EXPLOIT_TECHS]);

    const techMap = Object.fromEntries(techDetails.map(t => [t.technique_id, t]));

    const result = actors.map(a => ({
      ...a,
      exploit_techs: (a.exploit_techs || []).map(tid => ({
        id: tid,
        name: techMap[tid]?.name || tid,
        tactic: techMap[tid]?.tactic || '',
      })),
    }));

    res.json({ actors: result, kevs, total_actors: result.length, total_kevs: kevs.length });
  } catch(e) { next(e); }
});

app.get('/api/cti/actor-kev/:actor_id', async (req, res, next) => {
  try {
    const actorId = parseInt(req.params.actor_id);
    if (Number.isNaN(actorId)) return res.status(400).json({ error: 'invalid id' });
    const { rows: [actor] } = await db.query(
      `SELECT ta.*, ta.raw->>'id' as stix_id FROM threat_actors ta WHERE ta.id=$1`, [actorId]
    );
    if (!actor) return res.status(404).json({ error: 'Actor not found' });

    const { rows: techs } = await db.query(`
      SELECT at2.technique_id, mt.name, mt.tactic,
             (at2.technique_id = ANY($1)) AS is_exploit
      FROM actor_techniques at2
      LEFT JOIN mitre_techniques mt ON mt.technique_id = at2.technique_id
      WHERE at2.actor_stix_id = $2
      ORDER BY is_exploit DESC, mt.tactic`, [EXPLOIT_TECHS, actor.stix_id]);

    const { rows: kevs } = await db.query(`
      SELECT cve_id, vendor, product, description, cvss_score, added_to_kev, severity
      FROM vulnerabilities
      WHERE kev = true
      ORDER BY added_to_kev DESC NULLS LAST, cvss_score DESC NULLS LAST
      LIMIT 30`);

    res.json({ actor, techniques: techs, kev_cves: kevs });
  } catch(e) { next(e); }
});

// ── Detection feed export ───────────────────────────────────────────────────
// Sigma rule pack scoped to ATT&CK techniques implicated by a chosen
// CVE pool. Drop the YAML directly into a SIEM/EDR rule loader.
//
// /api/detections/sigma            — exposure scope (CVEs hitting your assets)
// /api/detections/sigma?scope=kev  — every active KEV's TTPs
// /api/detections/sigma?scope=all  — every Sigma rule we have
// /api/detections/sigma?level=high,critical — additional filter
//
// `Accept: application/json` returns metadata; default returns YAML stream.
async function detectionScope(scope) {
  if (scope === 'all') {
    const { rows } = await db.query(
      `SELECT id, title, level, status, file_path, raw_yaml
       FROM sigma_rules WHERE raw_yaml IS NOT NULL`);
    return { source: 'all', techniques: null, rows };
  }
  let techQuery;
  if (scope === 'kev') {
    techQuery = `SELECT DISTINCT unnest(technique_ids) FROM vulnerabilities WHERE kev = true AND technique_ids IS NOT NULL`;
  } else {
    // exposure: CVEs that hit any seeded asset
    techQuery = `SELECT DISTINCT unnest(v.technique_ids) FROM vulnerabilities v
                 JOIN asset_vulnerabilities av ON av.cve_id = v.cve_id
                 WHERE v.technique_ids IS NOT NULL`;
  }
  const techs = (await db.query(techQuery)).rows.map(r => Object.values(r)[0]).filter(Boolean);
  if (!techs.length) return { source: scope, techniques: [], rows: [] };
  const { rows } = await db.query(`
    SELECT DISTINCT sr.id, sr.title, sr.level, sr.status, sr.file_path, sr.raw_yaml,
                    ARRAY_AGG(DISTINCT srt.technique_id) AS via_techniques
    FROM sigma_rule_techniques srt
    JOIN sigma_rules sr ON sr.id = srt.rule_id
    WHERE srt.technique_id = ANY($1) AND sr.raw_yaml IS NOT NULL
    GROUP BY sr.id, sr.title, sr.level, sr.status, sr.file_path, sr.raw_yaml`, [techs]);
  return { source: scope, techniques: techs, rows };
}

app.get('/api/detections/sigma', async (req, res, next) => {
  try {
    const scope = ['exposure','kev','all'].includes(req.query.scope) ? req.query.scope : 'exposure';
    const allowedLevels = ['informational','low','medium','high','critical'];
    const levels = typeof req.query.level === 'string'
      ? req.query.level.split(',').map(s => s.trim().toLowerCase()).filter(l => allowedLevels.includes(l))
      : null;
    const { source, techniques, rows } = await detectionScope(scope);

    const filtered = levels?.length
      ? rows.filter(r => r.level && levels.includes(r.level))
      : rows;
    // Sort: critical → low, then alphabetical
    const order = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
    filtered.sort((a, b) => (order[a.level] ?? 9) - (order[b.level] ?? 9) ||
                            (a.title || '').localeCompare(b.title || ''));

    const accept = req.get('accept') || '';
    if (accept.includes('application/json')) {
      return res.json({
        scope: source,
        levels,
        technique_coverage: techniques,
        rule_count: filtered.length,
        rules: filtered.map(r => ({
          id: r.id, title: r.title, level: r.level, status: r.status,
          file_path: r.file_path, via_techniques: r.via_techniques,
        })),
      });
    }

    // Default: YAML stream — Sigma rule docs separated by ---
    const header = [
      `# CTI detection pack — generated ${new Date().toISOString()}`,
      `# scope=${source}` + (levels ? ` level=${levels.join(',')}` : ''),
      `# rules=${filtered.length}` + (techniques ? ` via ${techniques.length} ATT&CK techniques` : ''),
      `# source: https://threat-intel.example.com/api/detections/sigma`,
      ``, ``,
    ].join('\n');
    const body = filtered.map(r => r.raw_yaml.trimEnd()).join('\n---\n');
    res.set('Content-Type', 'application/x-yaml; charset=utf-8');
    res.set('Content-Disposition', `attachment; filename="cti-sigma-${source}.yml"`);
    res.send(header + body + '\n');
  } catch(e) { next(e); }
});

// ── Annotations: tags + notes on any entity ─────────────────────────────────
function _entityRef(req, res) {
  const kind = String(req.params.kind || '').toLowerCase();
  if (!ENTITY_KINDS.has(kind)) {
    res.status(400).json({ error: 'invalid kind', valid: [...ENTITY_KINDS] });
    return null;
  }
  const id = String(req.params.id || '').trim();
  if (!id) { res.status(400).json({ error: 'id required' }); return null; }
  return { kind, id };
}

app.get('/api/entities/:kind/:id/annotations', async (req, res, next) => {
  try {
    const ref = _entityRef(req, res); if (!ref) return;
    const { rows: tags } = await db.query(
      `SELECT id, tag, added_by, added_at FROM entity_tags
       WHERE entity_kind=$1 AND entity_id=$2 ORDER BY added_at DESC`, [ref.kind, ref.id]);
    const { rows: notes } = await db.query(
      `SELECT id, note, added_by, added_at FROM entity_notes
       WHERE entity_kind=$1 AND entity_id=$2 ORDER BY added_at DESC`, [ref.kind, ref.id]);
    res.json({ kind: ref.kind, id: ref.id, tags, notes });
  } catch(e) { next(e); }
});

app.post('/api/entities/:kind/:id/tags', writeLimiter, requireScope('annotations:write'), async (req, res, next) => {
  try {
    const ref = _entityRef(req, res); if (!ref) return;
    const tag = String(req.body?.tag || '').trim().slice(0, 50);
    if (!tag) return res.status(400).json({ error: 'tag required' });
    const by = (req.auth?.kind === 'master' ? 'master' : (req.auth?.name || 'token')).slice(0, 100);
    const { rows } = await db.query(
      `INSERT INTO entity_tags (entity_kind, entity_id, tag, added_by) VALUES ($1,$2,$3,$4)
       ON CONFLICT (entity_kind, entity_id, tag) DO NOTHING
       RETURNING id, tag, added_by, added_at`, [ref.kind, ref.id, tag, by]);
    res.status(rows.length ? 201 : 200).json(rows[0] || { tag, status: 'already_present' });
  } catch(e) { next(e); }
});

app.delete('/api/entities/:kind/:id/tags/:tag', writeLimiter, requireScope('annotations:write'), async (req, res, next) => {
  try {
    const ref = _entityRef(req, res); if (!ref) return;
    await db.query(
      `DELETE FROM entity_tags WHERE entity_kind=$1 AND entity_id=$2 AND tag=$3`,
      [ref.kind, ref.id, req.params.tag]);
    res.json({ ok: true });
  } catch(e) { next(e); }
});

app.post('/api/entities/:kind/:id/notes', writeLimiter, requireScope('annotations:write'), async (req, res, next) => {
  try {
    const ref = _entityRef(req, res); if (!ref) return;
    const note = String(req.body?.note || '').trim();
    if (!note) return res.status(400).json({ error: 'note required' });
    const by = (req.auth?.kind === 'master' ? 'master' : (req.auth?.name || 'token')).slice(0, 100);
    const { rows } = await db.query(
      `INSERT INTO entity_notes (entity_kind, entity_id, note, added_by) VALUES ($1,$2,$3,$4)
       RETURNING id, note, added_by, added_at`, [ref.kind, ref.id, note.slice(0, 4000), by]);
    res.status(201).json(rows[0]);
  } catch(e) { next(e); }
});

app.delete('/api/entities/:kind/:id/notes/:note_id', writeLimiter, requireScope('annotations:write'), async (req, res, next) => {
  try {
    const ref = _entityRef(req, res); if (!ref) return;
    const noteId = parseInt(req.params.note_id);
    if (Number.isNaN(noteId)) return res.status(400).json({ error: 'invalid note_id' });
    await db.query(
      `DELETE FROM entity_notes WHERE entity_kind=$1 AND entity_id=$2 AND id=$3`,
      [ref.kind, ref.id, noteId]);
    res.json({ ok: true });
  } catch(e) { next(e); }
});

// ── Trends — daily snapshots ────────────────────────────────────────────────
// /api/trends?days=30&keys=kev_count,exposed_kev (defaults to all metrics)
app.get('/api/trends', async (req, res, next) => {
  try {
    const days = Math.min(365, Math.max(1, parseInt(req.query.days || '30')));
    const keys = typeof req.query.keys === 'string'
      ? req.query.keys.split(',').map(k => k.trim()).filter(Boolean) : null;
    const { rows } = await db.query(`
      SELECT snapshot_date, captured_at, metrics
      FROM cti_snapshots
      WHERE snapshot_date >= CURRENT_DATE - $1::int
      ORDER BY snapshot_date ASC`, [days]);
    if (keys) {
      for (const r of rows) {
        const filtered = {};
        for (const k of keys) if (k in r.metrics) filtered[k] = r.metrics[k];
        r.metrics = filtered;
      }
    }
    res.json(rows);
  } catch(e) { next(e); }
});

app.get('/api/trends/latest', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT snapshot_date, captured_at, metrics
      FROM cti_snapshots ORDER BY snapshot_date DESC LIMIT 1`);
    if (!rows.length) return res.json({});
    res.json(rows[0]);
  } catch(e) { next(e); }
});

// ── Hunts (saved standing queries that fire Discord alerts) ─────────────────
app.get('/api/hunts', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT h.*,
             (SELECT COUNT(*) FROM hunt_alerts ha WHERE ha.hunt_id = h.id)::int AS total_alerts
      FROM hunts h
      ORDER BY h.created_at DESC`);
    res.json(rows);
  } catch(e) { next(e); }
});

app.post('/api/hunts', writeLimiter, requireScope('hunts:write'), async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.name || typeof b.name !== 'string') return res.status(400).json({ error: 'name required' });
    const severities = Array.isArray(b.severities)
      ? b.severities.filter(s => SEVERITIES.has(String(s).toUpperCase())).map(s => String(s).toUpperCase())
      : null;
    const min_epss = (b.min_epss_percentile != null && Number.isFinite(Number(b.min_epss_percentile)))
      ? Number(b.min_epss_percentile) : null;

    const { rows } = await db.query(`
      INSERT INTO hunts (name, description, q, severities, must_have_kev, must_have_poc,
                         min_epss_percentile, only_my_assets, enabled, notes)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [b.name.slice(0, 200),
       typeof b.description === 'string' ? b.description : null,
       typeof b.q === 'string' ? b.q : null,
       severities && severities.length ? severities : null,
       !!b.must_have_kev, !!b.must_have_poc,
       min_epss, !!b.only_my_assets,
       b.enabled === false ? false : true,
       typeof b.notes === 'string' ? b.notes : null]);
    res.status(201).json(rows[0]);
  } catch(e) {
    if (e.code === '23505') return res.status(409).json({ error: 'hunt name already exists' });
    next(e);
  }
});

app.put('/api/hunts/:id', writeLimiter, requireScope('hunts:write'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    const b = req.body || {};
    const sets = []; const params = [id];
    const set = (col, value) => { params.push(value); sets.push(`${col}=$${params.length}`); };

    if (typeof b.name === 'string')         set('name', b.name.slice(0, 200));
    if ('description' in b)                 set('description', typeof b.description === 'string' ? b.description : null);
    if ('q' in b)                           set('q', typeof b.q === 'string' ? b.q : null);
    if ('must_have_kev' in b)               set('must_have_kev', !!b.must_have_kev);
    if ('must_have_poc' in b)               set('must_have_poc', !!b.must_have_poc);
    if ('only_my_assets' in b)              set('only_my_assets', !!b.only_my_assets);
    if ('enabled' in b)                     set('enabled', !!b.enabled);
    if ('notes' in b)                       set('notes', typeof b.notes === 'string' ? b.notes : null);
    if ('min_epss_percentile' in b) {
      const v = b.min_epss_percentile == null ? null : Number(b.min_epss_percentile);
      set('min_epss_percentile', v != null && Number.isFinite(v) ? v : null);
    }
    if ('severities' in b) {
      const sev = Array.isArray(b.severities)
        ? b.severities.filter(s => SEVERITIES.has(String(s).toUpperCase())).map(s => String(s).toUpperCase())
        : null;
      set('severities', sev && sev.length ? sev : null);
    }

    if (sets.length === 0) return res.status(400).json({ error: 'no fields to update' });
    sets.push('updated_at = NOW()');
    const { rows } = await db.query(
      `UPDATE hunts SET ${sets.join(', ')} WHERE id=$1 RETURNING *`, params);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  } catch(e) { next(e); }
});

app.delete('/api/hunts/:id', writeLimiter, requireScope('hunts:write'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    await db.query(`DELETE FROM hunts WHERE id=$1`, [id]);
    res.json({ ok: true });
  } catch(e) { next(e); }
});

// ── Admin: scoped API tokens ────────────────────────────────────────────────
// Master-only — accept the master token directly (not a scoped 'admin'
// token) so a leaked admin token can't issue more tokens.
function requireMaster(req, res, next) {
  const header = req.get('authorization') || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return res.status(401).json({ error: 'auth required' });
  if (!_matchesMaster(m[1].trim())) return res.status(401).json({ error: 'master token required' });
  req.auth = { kind: 'master', scopes: ['*'] };
  next();
}

const VALID_SCOPES = new Set(['incidents:write', 'patch:write', 'assets:write', 'hunts:write', 'annotations:write', 'admin']);
const ENTITY_KINDS = new Set(['cve', 'actor', 'asset', 'ioc', 'tooling']);

app.post('/api/admin/tokens', writeLimiter, requireMaster, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.name || typeof b.name !== 'string') return res.status(400).json({ error: 'name required' });
    const scopes = Array.isArray(b.scopes) ? b.scopes.filter(s => VALID_SCOPES.has(s)) : [];
    if (!scopes.length) return res.status(400).json({ error: 'at least one valid scope required',
                                                      valid: [...VALID_SCOPES] });
    const expiresAt = b.expires_at && !Number.isNaN(Date.parse(b.expires_at)) ? b.expires_at : null;

    const raw = crypto.randomBytes(32).toString('hex');
    const hash = crypto.createHash('sha256').update(raw).digest('hex');
    const { rows } = await db.query(`
      INSERT INTO api_tokens (name, token_sha256, scopes, expires_at, notes)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING id, name, scopes, expires_at, created_at`,
      [b.name.slice(0, 200), hash, scopes, expiresAt,
       typeof b.notes === 'string' ? b.notes : null]);
    // Token shown once; never again.
    res.status(201).json({ ...rows[0], token: raw });
  } catch(e) { next(e); }
});

app.get('/api/admin/tokens', requireMaster, async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT id, name, scopes, created_at, expires_at, last_used_at, revoked_at, notes
      FROM api_tokens
      ORDER BY created_at DESC`);
    res.json(rows);
  } catch(e) { next(e); }
});

// HIBP — watchlist + exposures
app.get('/api/hibp/watchlist', requireMaster, async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT w.id, w.kind, w.value, w.enabled, w.added_at,
             COUNT(e.id)::int AS exposure_count,
             MAX(e.discovered_at) AS last_exposure_at
      FROM hibp_watchlist w
      LEFT JOIN hibp_exposures e ON e.watchlist_id = w.id
      GROUP BY w.id ORDER BY w.added_at DESC`);
    res.json(rows);
  } catch(e) { next(e); }
});

app.post('/api/hibp/watchlist', writeLimiter, requireMaster, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!['domain', 'account'].includes(b.kind))
      return res.status(400).json({ error: 'kind must be "domain" or "account"' });
    if (!b.value || typeof b.value !== 'string')
      return res.status(400).json({ error: 'value required' });
    const { rows } = await db.query(`
      INSERT INTO hibp_watchlist (kind, value, enabled) VALUES ($1, $2, $3)
      ON CONFLICT (kind, value) DO UPDATE SET enabled = EXCLUDED.enabled
      RETURNING *`, [b.kind, b.value.trim().toLowerCase(), b.enabled !== false]);
    res.status(201).json(rows[0]);
  } catch(e) { next(e); }
});

app.delete('/api/hibp/watchlist/:id', writeLimiter, requireMaster, async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    await db.query(`DELETE FROM hibp_watchlist WHERE id=$1`, [id]);
    res.json({ ok: true });
  } catch(e) { next(e); }
});

app.get('/api/hibp/exposures', async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT e.id, e.breach_name, e.breach_date, e.pwn_count, e.data_classes,
             e.description, e.discovered_at,
             w.kind  AS watch_kind, w.value AS watch_value
      FROM hibp_exposures e
      JOIN hibp_watchlist w ON w.id = e.watchlist_id
      ORDER BY e.breach_date DESC NULLS LAST, e.discovered_at DESC
      LIMIT 200`);
    res.json(rows);
  } catch(e) { next(e); }
});

// Audit log viewer — master only.
app.get('/api/admin/audit-log', requireMaster, async (req, res, next) => {
  try {
    const limit  = Math.min(500, Math.max(1, parseInt(req.query.limit  || '100')));
    const before = req.query.before;
    const actor  = req.query.actor;
    const target = req.query.target_kind;
    const where = []; const params = [];
    if (before) { params.push(before); where.push(`occurred_at < $${params.length}`); }
    if (actor)  { params.push(actor);  where.push(`actor = $${params.length}`); }
    if (target) { params.push(target); where.push(`target_kind = $${params.length}`); }
    params.push(limit);
    const sql = `SELECT id, occurred_at, actor, actor_kind, method, path, status,
                        target_kind, target_id, payload, ip, user_agent
                 FROM audit_log
                 ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
                 ORDER BY occurred_at DESC LIMIT $${params.length}`;
    const { rows } = await db.query(sql, params);
    res.json(rows);
  } catch(e) { next(e); }
});

// Webhooks — managed by master only (the secret never leaves storage)
const VALID_WEBHOOK_EVENTS = new Set(['priority_alert', 'hunt_match', 'incident_created']);

app.get('/api/admin/webhooks', requireMaster, async (_, res, next) => {
  try {
    const { rows } = await db.query(`
      SELECT id, name, url, event_types, enabled, created_at,
             last_fired_at, last_status, last_error, fire_count, notes,
             (secret IS NOT NULL) AS has_secret
      FROM webhooks ORDER BY created_at DESC`);
    res.json(rows);
  } catch(e) { next(e); }
});

app.post('/api/admin/webhooks', writeLimiter, requireMaster, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.name || !b.url) return res.status(400).json({ error: 'name and url required' });
    if (!/^https?:\/\//.test(b.url)) return res.status(400).json({ error: 'url must be http(s)://…' });
    const events = Array.isArray(b.event_types)
      ? b.event_types.filter(e => VALID_WEBHOOK_EVENTS.has(e)) : [];
    if (!events.length) return res.status(400).json({ error: 'at least one event type required',
                                                      valid: [...VALID_WEBHOOK_EVENTS] });
    const secret = b.secret === true ? crypto.randomBytes(32).toString('hex')
                                     : (typeof b.secret === 'string' ? b.secret : null);
    const { rows } = await db.query(`
      INSERT INTO webhooks (name, url, secret, event_types, enabled, notes)
      VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, name, url, event_types, enabled, created_at`,
      [b.name.slice(0, 200), b.url.slice(0, 500), secret, events,
       b.enabled !== false, typeof b.notes === 'string' ? b.notes : null]);
    // Return the secret once if we generated it.
    res.status(201).json({ ...rows[0], ...(secret && b.secret === true ? { secret } : {}) });
  } catch(e) {
    if (e.code === '23505') return res.status(409).json({ error: 'webhook name already exists' });
    next(e);
  }
});

app.put('/api/admin/webhooks/:id', writeLimiter, requireMaster, async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    const b = req.body || {};
    const sets = []; const params = [id];
    const set = (col, value) => { params.push(value); sets.push(`${col}=$${params.length}`); };

    if (typeof b.url === 'string' && /^https?:\/\//.test(b.url)) set('url', b.url);
    if ('enabled' in b) set('enabled', !!b.enabled);
    if ('notes' in b)   set('notes', typeof b.notes === 'string' ? b.notes : null);
    if (Array.isArray(b.event_types)) {
      const events = b.event_types.filter(e => VALID_WEBHOOK_EVENTS.has(e));
      if (events.length) set('event_types', events);
    }
    if (sets.length === 0) return res.status(400).json({ error: 'no fields to update' });
    const { rows } = await db.query(
      `UPDATE webhooks SET ${sets.join(', ')} WHERE id=$1
       RETURNING id, name, url, event_types, enabled, created_at, last_fired_at, last_status`, params);
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    res.json(rows[0]);
  } catch(e) { next(e); }
});

app.delete('/api/admin/webhooks/:id', writeLimiter, requireMaster, async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    await db.query(`DELETE FROM webhooks WHERE id=$1`, [id]);
    res.json({ ok: true });
  } catch(e) { next(e); }
});

app.post('/api/admin/tokens/:id/revoke', writeLimiter, requireMaster, async (req, res, next) => {
  try {
    const id = parseInt(req.params.id);
    if (Number.isNaN(id)) return res.status(400).json({ error: 'invalid id' });
    const { rows } = await db.query(
      `UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL RETURNING id, name, revoked_at`,
      [id]);
    if (!rows.length) return res.status(404).json({ error: 'not found or already revoked' });
    res.json(rows[0]);
  } catch(e) { next(e); }
});

// ── TAXII 2.1 server — STIX 2.1 collections (read-only) ─────────────────────
// Gate: CTI_TAXII_PUBLIC=true (default) → unauthenticated reads allowed.
// Set to false in cti-site.env to require any valid bearer (master or scoped).
const TAXII_PUBLIC = process.env.CTI_TAXII_PUBLIC !== 'false';

async function taxiiGate(req, res, next) {
  if (TAXII_PUBLIC) return next();
  const header = req.get('authorization') || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return res.status(401).json({ title: 'auth required', http_status: 401 });
  const raw = m[1].trim();
  if (_matchesMaster(raw)) return next();
  const t = await _resolveScopedToken(raw);
  if (!t) return res.status(401).json({ title: 'invalid token', http_status: 401 });
  next();
}

// Endpoints:
//   GET /taxii2/                                       discovery
//   GET /taxii2/api/                                   api-root
//   GET /taxii2/api/collections/                       list collections
//   GET /taxii2/api/collections/:id/                   collection metadata
//   GET /taxii2/api/collections/:id/objects/           STIX bundle
const TAXII_TYPE = 'application/taxii+json;version=2.1';
const STIX_NS    = 'a4d70b75-6f4a-5d19-9137-da863edd33d7';   // fixed namespace for uuidv5
const TAXII_BASE = 'https://threat-intel.example.com';

function uuidv5(name) {
  const ns = Buffer.from(STIX_NS.replace(/-/g, ''), 'hex');
  const h = crypto.createHash('sha1');
  h.update(ns);
  h.update(name, 'utf8');
  const b = h.digest();
  b[6] = (b[6] & 0x0f) | 0x50;
  b[8] = (b[8] & 0x3f) | 0x80;
  return [b.slice(0,4), b.slice(4,6), b.slice(6,8), b.slice(8,10), b.slice(10,16)]
    .map(s => s.toString('hex')).join('-');
}

function stixId(type, name) { return `${type}--${uuidv5(`${type}:${name}`)}`; }
function isoZ(d) { return d ? new Date(d).toISOString() : new Date().toISOString(); }

// FIRST.org TLP 2.0 marking-definition object IDs.
const TLP_MARKING = {
  'CLEAR':         'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487',  // TLP:WHITE/CLEAR
  'GREEN':         'marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb',
  'AMBER':         'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
  'AMBER+STRICT':  'marking-definition--826578e1-40ad-459f-bc73-ede076f81f37',
  'RED':           'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed',
};

const COLLECTIONS = {
  'kev': {
    id: '00000000-0000-0000-0000-000000000001',
    title: 'CISA KEV — Known Exploited Vulnerabilities',
    description: 'Vulnerabilities currently on the CISA Known Exploited Vulnerabilities catalog. Updated as ingest runs.',
    can_read: true, can_write: false,
    media_types: [TAXII_TYPE],
  },
  'exposure': {
    id: '00000000-0000-0000-0000-000000000002',
    title: 'Exposure — CVEs affecting tracked assets',
    description: 'Vulnerabilities matched against assets via vendor/product. Useful subscription for downstream tools that should react to your specific stack.',
    can_read: true, can_write: false,
    media_types: [TAXII_TYPE],
  },
  'actors': {
    id: '00000000-0000-0000-0000-000000000003',
    title: 'Threat actors (MITRE ATT&CK groups)',
    description: 'STIX threat-actor objects — the MITRE ATT&CK groups corpus.',
    can_read: true, can_write: false,
    media_types: [TAXII_TYPE],
  },
  'indicators': {
    id: '00000000-0000-0000-0000-000000000004',
    title: 'Indicators of compromise (last 30 days)',
    description: 'STIX indicator objects derived from intel_feed: malicious URLs, IPs, file hashes, SSL fingerprints. 30-day rolling window.',
    can_read: true, can_write: false,
    media_types: [TAXII_TYPE],
  },
};
const COLLECTION_BY_UUID = Object.fromEntries(Object.entries(COLLECTIONS)
  .map(([k, v]) => [v.id, { ...v, slug: k }]));

function taxiiHeaders(res) {
  res.set('Content-Type', TAXII_TYPE);
}

app.get('/taxii2/', taxiiGate, (_, res) => {
  taxiiHeaders(res);
  res.json({
    title: 'threat-intel.example.com TAXII 2.1',
    description: 'Read-only TAXII server publishing CTI from threat-intel.example.com.',
    contact: 'noreply@example.com',
    default: `${TAXII_BASE}/taxii2/api/`,
    api_roots: [`${TAXII_BASE}/taxii2/api/`],
  });
});

app.get('/taxii2/api/', taxiiGate, (_, res) => {
  taxiiHeaders(res);
  res.json({
    title: 'CTI API root',
    description: 'STIX 2.1 collections from threat-intel.example.com',
    versions: ['application/taxii+json;version=2.1'],
    max_content_length: 5 * 1024 * 1024,
  });
});

app.get('/taxii2/api/collections/', taxiiGate, (_, res) => {
  taxiiHeaders(res);
  const collections = Object.entries(COLLECTIONS).map(([slug, c]) => ({
    id: c.id, title: c.title, description: c.description,
    can_read: c.can_read, can_write: c.can_write, media_types: c.media_types,
    alias: slug,
  }));
  res.json({ collections });
});

app.get('/taxii2/api/collections/:id/', taxiiGate, (req, res) => {
  taxiiHeaders(res);
  const c = COLLECTION_BY_UUID[req.params.id] || COLLECTIONS[req.params.id];
  if (!c) return res.status(404).json({ title: 'Not found', http_status: 404 });
  res.json({
    id: c.id, title: c.title, description: c.description,
    can_read: c.can_read, can_write: c.can_write, media_types: c.media_types,
  });
});

// STIX object factories — pure functions producing STIX 2.1 dicts.
function stixVulnerability(v) {
  return {
    type: 'vulnerability',
    spec_version: '2.1',
    id: stixId('vulnerability', v.cve_id),
    created: isoZ(v.created_at || v.published_at),
    modified: isoZ(v.updated_at || v.published_at),
    name: v.cve_id,
    description: v.description || undefined,
    external_references: [{
      source_name: 'cve',
      external_id: v.cve_id,
      url: `https://www.cve.org/CVERecord?id=${v.cve_id}`,
    }, ...(v.kev ? [{
      source_name: 'cisa-kev',
      url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
      description: `Added to CISA KEV ${v.added_to_kev ? new Date(v.added_to_kev).toISOString().slice(0,10) : ''}`,
    }] : [])],
    labels: [
      v.severity ? `severity-${String(v.severity).toLowerCase()}` : null,
      v.kev ? 'cisa-kev' : null,
      v.has_public_poc ? 'public-poc' : null,
      v.has_metasploit_module ? 'metasploit' : null,
    ].filter(Boolean),
    x_cti_cvss_score: v.cvss_score ?? undefined,
    x_cti_epss_score: v.epss_score ?? undefined,
    x_cti_epss_percentile: v.epss_percentile ?? undefined,
    x_cti_vendor: v.vendor || undefined,
    x_cti_product: v.product || undefined,
  };
}

function stixActor(a) {
  return {
    type: 'threat-actor',
    spec_version: '2.1',
    id: stixId('threat-actor', a.name),
    created: isoZ(a.created_at || a.first_seen),
    modified: isoZ(a.last_seen || a.created_at),
    name: a.name,
    aliases: a.aliases || undefined,
    description: a.description || undefined,
    primary_motivation: a.motivation ? String(a.motivation).toLowerCase() : undefined,
    threat_actor_types: ['unknown'],
    first_seen: a.first_seen ? isoZ(a.first_seen) : undefined,
    last_seen: a.last_seen ? isoZ(a.last_seen) : undefined,
    x_cti_origin: a.origin || undefined,
  };
}

function _ipv4Pattern(ip) { return `[ipv4-addr:value = '${ip}']`; }
function _urlPattern(u)   { return `[url:value = '${u.replace(/'/g, "\\'")}']`; }
function _md5Pattern(h)   { return `[file:hashes.'SHA-256' = '${h}']`; }

function stixIndicator(it) {
  let pattern;
  if (it.type === 'url') pattern = _urlPattern(it.title || '');
  else if (it.type === 'malware' && it.ref_id?.startsWith('mb-')) pattern = _md5Pattern(it.ref_id.slice(3));
  else if (it.type === 'c2_ip' || it.type === 'ip_range') {
    const ip = it.raw?.ip || (it.title || '').match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/)?.[0];
    pattern = ip ? _ipv4Pattern(ip) : null;
  }
  if (!pattern) return null;
  const marking = TLP_MARKING[it.tlp] || TLP_MARKING.CLEAR;
  return {
    type: 'indicator',
    spec_version: '2.1',
    id: stixId('indicator', it.ref_id),
    created: isoZ(it.created_at || it.occurred_at),
    modified: isoZ(it.created_at || it.occurred_at),
    name: it.title || it.ref_id,
    description: it.description || undefined,
    indicator_types: ['malicious-activity'],
    pattern,
    pattern_type: 'stix',
    pattern_version: '2.1',
    valid_from: isoZ(it.occurred_at),
    labels: it.tags || undefined,
    object_marking_refs: [marking],
    x_cti_source: it.source || undefined,
    x_cti_severity: it.severity || undefined,
    x_cti_tlp: it.tlp || 'CLEAR',
  };
}

async function buildCollectionObjects(slug, limit, after) {
  if (slug === 'kev') {
    const { rows } = await db.query(`
      SELECT cve_id, description, severity, cvss_score, epss_score, epss_percentile,
             kev, has_public_poc, has_metasploit_module, vendor, product,
             added_to_kev, published_at, created_at, updated_at
      FROM vulnerabilities WHERE kev = true
        ${after ? 'AND updated_at > $2' : ''}
      ORDER BY updated_at DESC, cve_id LIMIT $1`,
      after ? [limit, after] : [limit]);
    return rows.map(stixVulnerability);
  }
  if (slug === 'exposure') {
    const { rows } = await db.query(`
      SELECT DISTINCT v.cve_id, v.description, v.severity, v.cvss_score,
             v.epss_score, v.epss_percentile, v.kev, v.has_public_poc,
             v.has_metasploit_module, v.vendor, v.product,
             v.added_to_kev, v.published_at, v.created_at, v.updated_at
      FROM vulnerabilities v
      JOIN asset_vulnerabilities av ON av.cve_id = v.cve_id
      ${after ? 'WHERE v.updated_at > $2' : ''}
      ORDER BY v.updated_at DESC, v.cve_id LIMIT $1`,
      after ? [limit, after] : [limit]);
    return rows.map(stixVulnerability);
  }
  if (slug === 'actors') {
    const { rows } = await db.query(`
      SELECT id, name, aliases, motivation, origin, description,
             first_seen, last_seen, created_at FROM threat_actors
      ORDER BY name LIMIT $1`, [limit]);
    return rows.map(stixActor);
  }
  if (slug === 'indicators') {
    // TLP gate: public TAXII only emits CLEAR; authenticated TAXII also CLEAR+GREEN.
    // AMBER/RED are never broadcast via the standard collection.
    const allowedTlps = TAXII_PUBLIC ? ['CLEAR'] : ['CLEAR', 'GREEN'];
    const { rows } = await db.query(`
      SELECT id, type, ref_id, title, description, severity, tags, source,
             occurred_at, created_at, raw, tlp FROM intel_feed
      WHERE occurred_at > NOW() - INTERVAL '30 days'
        AND tlp = ANY($2::text[])
      ORDER BY occurred_at DESC LIMIT $1`, [limit, allowedTlps]);
    return rows.map(stixIndicator).filter(Boolean);
  }
  return [];
}

app.get('/taxii2/api/collections/:id/objects/', taxiiGate, async (req, res, next) => {
  try {
    taxiiHeaders(res);
    const c = COLLECTION_BY_UUID[req.params.id] || COLLECTIONS[req.params.id];
    if (!c) return res.status(404).json({ title: 'Not found', http_status: 404 });
    const limit = Math.min(2000, Math.max(1, parseInt(req.query.limit || '500')));
    const objects = await buildCollectionObjects(c.slug || req.params.id, limit, null);
    res.json({
      objects,
      more: false,
    });
  } catch(e) { next(e); }
});

// ── 404 for unknown API routes (must be before SPA fallback) ─────────────────
app.use('/api', (_, res) => res.status(404).json({ error: 'not found' }));

// ── SPA fallback ──────────────────────────────────────────────────────────────
app.get('*', (_, res) => res.sendFile(path.join(__dirname, '../dist/index.html')));

// ── Error handler — log full error server-side, return generic to client ─────
app.use((err, req, res, _next) => {
  const id = crypto.randomBytes(4).toString('hex');
  console.error(`[server] err ${id} ${req.method} ${req.path}:`, err.stack || err.message);
  if (err.message && err.message.startsWith('CORS:')) return res.status(403).json({ error: 'cors blocked' });
  res.status(500).json({ error: 'internal error', id });
});

app.listen(PORT, () => console.log(`CTI server on :${PORT} (env=${NODE_ENV}, origins=${ALLOWED_ORIGINS.length})`));
