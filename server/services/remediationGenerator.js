// server/services/remediationGenerator.js
//
// Builds a four-section remediation playbook for a CVE by combining:
//   1. Authoritative references already in the DB (NVD refs, vendor advisories,
//      KEV "required action" text, CWE descriptions, exploit links).
//   2. An LLM synthesis pass (Anthropic API) that turns the references into
//      concrete patching / compensating-control / detection / validation steps.
//
// If ANTHROPIC_API_KEY is unset the generator falls back to a deterministic
// stub that just surfaces the raw references — so the feature still ships in
// environments without LLM access.

const { db } = require('../db');

const MODEL = process.env.CTI_REMEDIATION_MODEL || 'claude-sonnet-4-6';
const API_URL = 'https://api.anthropic.com/v1/messages';
const SYSTEM_PROMPT = `You are a senior detection engineer writing actionable
remediation playbooks for a defender-facing CTI portal. You will be given a
CVE record and a list of authoritative references. Produce a JSON object with
exactly these keys:

  patching_method        — Concrete vendor patch / version-upgrade steps.
                           If no patch exists, say so explicitly.
  compensating_controls  — Mitigations to apply if patching is delayed
                           (WAF rules, network segmentation, feature toggles,
                           config hardening). Be specific.
  detection_method       — How a SOC would detect exploitation (Sigma rule
                           hints, log sources, indicator types, MITRE ATT&CK
                           techniques). Reference the ATT&CK IDs supplied.
  validation_method      — How to verify the fix actually closed the vuln
                           (version check, exploit replay, scanner signature,
                           pen-test query). Must be repeatable.

Each value is markdown, max ~150 words. Cite sources inline using
[label](url) with the urls supplied — do not invent URLs. Do not include any
prose outside the JSON object.`;

// ---------- public API ----------

async function generateForCve(cveId, { force = false } = {}) {
  const existing = await loadExisting(cveId);
  if (existing && !force) return existing;

  const ctx = await gatherContext(cveId);
  if (!ctx) {
    const err = new Error(`CVE ${cveId} not found`);
    err.status = 404;
    throw err;
  }

  let body;
  let generatedBy = 'nvd';
  let model = null;

  if (process.env.ANTHROPIC_API_KEY) {
    try {
      body = await callAnthropic(ctx);
      generatedBy = 'hybrid';
      model = MODEL;
    } catch (e) {
      console.error('[remediation] LLM call failed, falling back to stub:', e.message);
      body = stubPayload(ctx);
    }
  } else {
    body = stubPayload(ctx);
  }

  const sources = ctx.references.map(r => ({
    label: r.label,
    url: r.url,
    kind: r.kind,
  }));

  const row = await upsert(cveId, {
    ...body,
    sources,
    generated_by: generatedBy,
    model,
  });
  return row;
}

async function loadExisting(cveId) {
  const { rows } = await db.query(
    'SELECT * FROM cve_remediation WHERE cve_id = $1',
    [cveId]
  );
  return rows[0] || null;
}

async function saveManual(cveId, patch) {
  const fields = ['patching_method', 'compensating_controls',
                  'detection_method', 'validation_method'];
  const sets = [];
  const vals = [cveId];
  let i = 2;
  for (const f of fields) {
    if (patch[f] !== undefined) {
      sets.push(`${f} = $${i++}`);
      vals.push(patch[f]);
    }
  }
  if (sets.length === 0) return loadExisting(cveId);

  sets.push(`analyst_reviewed = TRUE`);
  sets.push(`generated_by = 'manual'`);

  const sql = `
    INSERT INTO cve_remediation (cve_id, ${fields.join(', ')},
                                 analyst_reviewed, generated_by)
    VALUES ($1, ${fields.map((_, idx) => '$' + (idx + 2)).join(', ')},
            TRUE, 'manual')
    ON CONFLICT (cve_id) DO UPDATE SET ${sets.join(', ')}
    RETURNING *`;
  // Pad missing fields with NULL so the insert column list matches.
  const insertVals = [cveId, ...fields.map(f => patch[f] ?? null)];
  const { rows } = await db.query(sql, insertVals);
  return rows[0];
}

// ---------- internals ----------

async function gatherContext(cveId) {
  const { rows } = await db.query(
    `SELECT v.cve_id, v.vendor, v.product, v.description, v.cvss_score,
            v.cisa_required_action, v.cisa_due_date, v.kev,
            COALESCE(v.cwe, '[]'::jsonb) AS cwe,
            COALESCE(v.references, '[]'::jsonb) AS refs
       FROM vulnerabilities v
      WHERE v.cve_id = $1`,
    [cveId]
  );
  if (rows.length === 0) return null;
  const v = rows[0];

  const techRes = await db.query(
    `SELECT t.technique_id, t.name
       FROM mitre_techniques t
       JOIN cve_techniques ct ON ct.technique_id = t.technique_id
      WHERE ct.cve_id = $1`,
    [cveId]
  ).catch(() => ({ rows: [] }));

  const exploitRes = await db.query(
    `SELECT source, url, title
       FROM exploit_availability
      WHERE cve_id = $1
      LIMIT 10`,
    [cveId]
  ).catch(() => ({ rows: [] }));

  const references = [];
  // NVD-style references
  for (const r of v.refs || []) {
    if (!r || !r.url) continue;
    references.push({
      label: r.name || hostnameOf(r.url) || 'reference',
      url: r.url,
      kind: classifyRef(r),
    });
  }
  // KEV required action gets pulled in as a synthetic reference so the LLM
  // weights it heavily.
  if (v.kev && v.cisa_required_action) {
    references.push({
      label: 'CISA KEV required action',
      url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`,
      kind: 'kev',
    });
  }
  // Exploit availability
  for (const e of exploitRes.rows) {
    references.push({
      label: `${e.source}: ${e.title || e.url}`,
      url: e.url,
      kind: 'exploit',
    });
  }

  return {
    cve: v,
    techniques: techRes.rows,
    references: dedupeRefs(references).slice(0, 40),
  };
}

function classifyRef(r) {
  const tags = Array.isArray(r.tags) ? r.tags.map(t => t.toLowerCase()) : [];
  if (tags.some(t => t.includes('patch') || t.includes('vendor'))) return 'vendor-patch';
  if (tags.some(t => t.includes('advisory'))) return 'advisory';
  if (tags.some(t => t.includes('exploit') || t.includes('poc'))) return 'exploit';
  if (tags.some(t => t.includes('mitigation'))) return 'mitigation';
  return 'reference';
}

function hostnameOf(url) {
  try { return new URL(url).hostname; } catch { return null; }
}

function dedupeRefs(refs) {
  const seen = new Set();
  return refs.filter(r => {
    if (seen.has(r.url)) return false;
    seen.add(r.url);
    return true;
  });
}

async function callAnthropic(ctx) {
  const userMsg = buildUserMessage(ctx);
  const res = await fetch(API_URL, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': process.env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: MODEL,
      max_tokens: 2048,
      system: SYSTEM_PROMPT,
      messages: [{ role: 'user', content: userMsg }],
    }),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Anthropic ${res.status}: ${text.slice(0, 200)}`);
  }
  const json = await res.json();
  const text = (json.content || [])
    .filter(b => b.type === 'text')
    .map(b => b.text)
    .join('');
  return parseLlmJson(text);
}

function buildUserMessage(ctx) {
  const v = ctx.cve;
  const lines = [];
  lines.push(`CVE: ${v.cve_id}`);
  lines.push(`Vendor / Product: ${v.vendor || '?'} / ${v.product || '?'}`);
  lines.push(`CVSS: ${v.cvss_score ?? '?'}`);
  lines.push(`KEV: ${v.kev ? 'yes' : 'no'}`);
  if (v.cisa_required_action) {
    lines.push(`CISA required action: ${v.cisa_required_action}`);
  }
  if (Array.isArray(v.cwe) && v.cwe.length) {
    lines.push(`CWE: ${v.cwe.map(c => c.id || c).join(', ')}`);
  }
  if (ctx.techniques.length) {
    lines.push(`MITRE ATT&CK: ` +
      ctx.techniques.map(t => `${t.technique_id} ${t.name}`).join('; '));
  }
  lines.push('');
  lines.push('Description:');
  lines.push(v.description || '(none)');
  lines.push('');
  lines.push('References (use these urls when citing — do not invent):');
  for (const r of ctx.references) {
    lines.push(`- [${r.kind}] ${r.label} — ${r.url}`);
  }
  lines.push('');
  lines.push('Respond with JSON only — keys: patching_method, ' +
             'compensating_controls, detection_method, validation_method.');
  return lines.join('\n');
}

function parseLlmJson(text) {
  // Tolerate fenced code blocks: ```json ... ```
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/);
  const raw = fenced ? fenced[1] : text;
  // Find the first { ... } block
  const start = raw.indexOf('{');
  const end = raw.lastIndexOf('}');
  if (start < 0 || end < 0) {
    throw new Error('LLM response missing JSON');
  }
  const obj = JSON.parse(raw.slice(start, end + 1));
  return {
    patching_method: obj.patching_method || null,
    compensating_controls: obj.compensating_controls || null,
    detection_method: obj.detection_method || null,
    validation_method: obj.validation_method || null,
  };
}

function stubPayload(ctx) {
  const v = ctx.cve;
  const refs = ctx.references;
  const refLines = refs.length
    ? refs.slice(0, 6).map(r => `- [${r.label}](${r.url})`).join('\n')
    : '_No vendor references available — manual research required._';

  const kev = v.kev && v.cisa_required_action
    ? `**CISA-mandated action:** ${v.cisa_required_action}` +
      (v.cisa_due_date ? ` (due ${new Date(v.cisa_due_date).toISOString().slice(0, 10)})` : '')
    : null;

  return {
    patching_method:
      (kev ? kev + '\n\n' : '') +
      `Patch references for ${v.vendor || 'the vendor'} ` +
      `${v.product || 'product'}:\n\n${refLines}\n\n` +
      `_LLM synthesis disabled (ANTHROPIC_API_KEY not set). ` +
      `Click "Regenerate" once configured to expand this section._`,
    compensating_controls:
      `Until the patch is verified in production:\n\n` +
      `- Restrict network exposure of the affected service.\n` +
      `- Apply a virtual-patch / WAF rule for the underlying CWE if any.\n` +
      `- Enable auth logging on the affected endpoint.\n\n` +
      `_LLM synthesis disabled — fill in service-specific controls manually._`,
    detection_method:
      (ctx.techniques.length
        ? `Detection should focus on MITRE ATT&CK techniques: ` +
          ctx.techniques.map(t => `${t.technique_id} (${t.name})`).join(', ') +
          '.\n\n'
        : '') +
      `Linked Sigma rules can be exported from /api/sigma/cve/${v.cve_id}.`,
    validation_method:
      `1. Confirm the affected package version is >= the fixed release.\n` +
      `2. Re-run the linked PoC (see exploit references) against a staging copy.\n` +
      `3. Re-scan with the asset inventory: GET /api/exposure?cve_id=${v.cve_id}` +
      ` should return zero rows.`,
  };
}

async function upsert(cveId, row) {
  const { rows } = await db.query(
    `INSERT INTO cve_remediation
       (cve_id, patching_method, compensating_controls,
        detection_method, validation_method, sources, generated_by, model,
        generated_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, NOW(), NOW())
     ON CONFLICT (cve_id) DO UPDATE SET
       patching_method       = EXCLUDED.patching_method,
       compensating_controls = EXCLUDED.compensating_controls,
       detection_method      = EXCLUDED.detection_method,
       validation_method     = EXCLUDED.validation_method,
       sources               = EXCLUDED.sources,
       generated_by          = EXCLUDED.generated_by,
       model                 = EXCLUDED.model,
       generated_at          = NOW()
     RETURNING *`,
    [
      cveId,
      row.patching_method,
      row.compensating_controls,
      row.detection_method,
      row.validation_method,
      JSON.stringify(row.sources || []),
      row.generated_by,
      row.model,
    ]
  );
  return rows[0];
}

module.exports = {
  generateForCve,
  loadExisting,
  saveManual,
};
