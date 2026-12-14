import React, { useEffect, useState } from 'react';

const BASE = import.meta.env.VITE_API_BASE || '';

function fmtDate(x) { return x ? new Date(x).toLocaleString() : '—'; }

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

function Pill({ children, color }) {
  return (
    <span className="badge" style={{
      fontSize: 10, marginRight: 4, marginBottom: 2, display: 'inline-block',
      background: color ? `${color}22` : 'var(--bg-secondary)',
      color: color || 'var(--text-secondary)',
      border: color ? `1px solid ${color}44` : '1px solid var(--border)',
      padding: '2px 6px', borderRadius: 4,
    }}>{children}</span>
  );
}

export default function Hunts() {
  const [hunts, setHunts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [token, setToken] = useState(() => localStorage.getItem('cti_api_token') || '');
  const [showCreate, setShowCreate] = useState(false);
  const [draft, setDraft] = useState({
    name: '', description: '', q: '', severities: [],
    must_have_kev: false, must_have_poc: false,
    min_epss_percentile: '', only_my_assets: false, enabled: true,
  });

  function saveToken(v) {
    setToken(v);
    if (v) localStorage.setItem('cti_api_token', v);
    else   localStorage.removeItem('cti_api_token');
  }

  async function load() {
    setLoading(true); setError(null);
    try {
      const r = await fetch(`${BASE}/api/hunts`);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      setHunts(await r.json());
    } catch (e) { setError(e.message); }
    finally    { setLoading(false); }
  }
  useEffect(() => { load(); }, []);

  async function authedFetch(path, init = {}) {
    if (!token) throw new Error('API token required — set it at the top of the page');
    const r = await fetch(`${BASE}${path}`, {
      ...init,
      headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json', ...(init.headers || {}) },
    });
    if (!r.ok) {
      const txt = await r.text();
      throw new Error(`HTTP ${r.status} — ${txt.slice(0, 200)}`);
    }
    return r.json();
  }

  async function create() {
    try {
      const body = {
        name: draft.name.trim(),
        description: draft.description.trim() || null,
        q: draft.q.trim() || null,
        severities: draft.severities.length ? draft.severities : null,
        must_have_kev: draft.must_have_kev,
        must_have_poc: draft.must_have_poc,
        min_epss_percentile: draft.min_epss_percentile === '' ? null : Number(draft.min_epss_percentile),
        only_my_assets: draft.only_my_assets,
        enabled: draft.enabled,
      };
      if (!body.name) throw new Error('name required');
      await authedFetch('/api/hunts', { method: 'POST', body: JSON.stringify(body) });
      setShowCreate(false);
      setDraft({ name: '', description: '', q: '', severities: [],
                 must_have_kev: false, must_have_poc: false,
                 min_epss_percentile: '', only_my_assets: false, enabled: true });
      load();
    } catch (e) { alert(e.message); }
  }

  async function toggleEnabled(h) {
    try {
      await authedFetch(`/api/hunts/${h.id}`, { method: 'PUT', body: JSON.stringify({ enabled: !h.enabled }) });
      load();
    } catch (e) { alert(e.message); }
  }

  async function remove(h) {
    if (!confirm(`Delete hunt "${h.name}"? (${h.total_alerts} alerts will be lost)`)) return;
    try {
      await authedFetch(`/api/hunts/${h.id}`, { method: 'DELETE' });
      load();
    } catch (e) { alert(e.message); }
  }

  function toggleSev(s) {
    setDraft(d => ({
      ...d,
      severities: d.severities.includes(s)
        ? d.severities.filter(x => x !== s)
        : [...d.severities, s],
    }));
  }

  return (
    <div className="page">
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom: 4 }}>
        <div>
          <div className="page-title">🎣 Saved hunts</div>
          <div className="page-subtitle">
            Standing queries that fire Discord alerts on new matches. Evaluated every 30 minutes.
          </div>
        </div>
        <button className="btn" onClick={() => setShowCreate(s => !s)}>
          {showCreate ? 'Cancel' : '+ New hunt'}
        </button>
      </div>

      {/* Token input */}
      <div className="card" style={{ marginBottom: 16, padding: 12 }}>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12 }}>
          <span style={{ color: 'var(--text-muted)' }}>API token:</span>
          <input
            type="password"
            placeholder="Bearer token (master or scope=hunts:write)"
            value={token}
            onChange={e => saveToken(e.target.value)}
            style={{ flex: 1, padding: 6, fontFamily: 'monospace' }}
          />
          {token && <span style={{ color: 'var(--severity-low)' }}>✓ saved to localStorage</span>}
        </div>
      </div>

      {showCreate && (
        <div className="card" style={{ marginBottom: 16, padding: 16 }}>
          <div className="card-title" style={{ marginBottom: 10 }}>Create hunt</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, fontSize: 12 }}>
            <label>
              <div style={{ marginBottom: 4 }}>Name *</div>
              <input value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })}
                     style={{ width: '100%', padding: 6 }} placeholder="e.g. Cisco firewall — exploitable" />
            </label>
            <label>
              <div style={{ marginBottom: 4 }}>Description</div>
              <input value={draft.description} onChange={e => setDraft({ ...draft, description: e.target.value })}
                     style={{ width: '100%', padding: 6 }} placeholder="optional" />
            </label>
            <label style={{ gridColumn: '1 / -1' }}>
              <div style={{ marginBottom: 4 }}>Search query (websearch tsquery)</div>
              <input value={draft.q} onChange={e => setDraft({ ...draft, q: e.target.value })}
                     style={{ width: '100%', padding: 6, fontFamily: 'monospace' }}
                     placeholder='e.g. "log4j" OR apache -windows' />
            </label>
            <div>
              <div style={{ marginBottom: 4 }}>Severities (any)</div>
              <div>
                {SEVERITIES.map(s => (
                  <label key={s} style={{ marginRight: 10, fontSize: 11 }}>
                    <input type="checkbox" checked={draft.severities.includes(s)} onChange={() => toggleSev(s)} /> {s}
                  </label>
                ))}
              </div>
            </div>
            <label>
              <div style={{ marginBottom: 4 }}>Min EPSS percentile (0-1)</div>
              <input value={draft.min_epss_percentile}
                     onChange={e => setDraft({ ...draft, min_epss_percentile: e.target.value })}
                     style={{ width: '100%', padding: 6 }} placeholder="0.95 for top 5%" />
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input type="checkbox" checked={draft.must_have_kev}
                     onChange={e => setDraft({ ...draft, must_have_kev: e.target.checked })} />
              Must be on CISA KEV
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input type="checkbox" checked={draft.must_have_poc}
                     onChange={e => setDraft({ ...draft, must_have_poc: e.target.checked })} />
              Must have public PoC
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input type="checkbox" checked={draft.only_my_assets}
                     onChange={e => setDraft({ ...draft, only_my_assets: e.target.checked })} />
              Only CVEs hitting my assets
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input type="checkbox" checked={draft.enabled}
                     onChange={e => setDraft({ ...draft, enabled: e.target.checked })} />
              Enabled (start firing immediately)
            </label>
          </div>
          <div style={{ marginTop: 12, display: 'flex', gap: 8 }}>
            <button className="btn" onClick={create}>Create hunt</button>
            <button className="btn" onClick={() => setShowCreate(false)}
                    style={{ background: 'transparent' }}>Cancel</button>
          </div>
        </div>
      )}

      {error  && <div className="error-box">⚠ {error}</div>}
      {loading && <div className="loading"><div className="spinner" /> Loading…</div>}

      {!loading && !hunts.length && (
        <div className="card" style={{ padding: 30, textAlign: 'center', color: 'var(--text-muted)' }}>
          No hunts yet. Click <strong>+ New hunt</strong> to create one.
        </div>
      )}

      {!loading && hunts.map(h => (
        <div key={h.id} className="card" style={{ marginBottom: 12 }}>
          <div className="card-header">
            <div>
              <span className="card-title">{h.name}</span>
              {h.enabled
                ? <Pill color="var(--severity-low)">enabled</Pill>
                : <Pill>disabled</Pill>}
              <Pill color="var(--accent-blue)">{h.total_alerts} alerts total</Pill>
              {h.last_match_count > 0 && <Pill color="var(--severity-medium)">{h.last_match_count} last run</Pill>}
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <button className="btn" onClick={() => toggleEnabled(h)} style={{ fontSize: 11 }}>
                {h.enabled ? 'Disable' : 'Enable'}
              </button>
              <button className="btn" onClick={() => remove(h)} style={{ fontSize: 11, color: 'var(--severity-critical)' }}>
                Delete
              </button>
            </div>
          </div>
          <div style={{ padding: '12px 16px', fontSize: 12 }}>
            {h.description && <div style={{ marginBottom: 6, fontStyle: 'italic', color: 'var(--text-secondary)' }}>
              {h.description}
            </div>}
            <div style={{ marginBottom: 4 }}>
              <span style={{ color: 'var(--text-muted)' }}>Filters: </span>
              {h.q && <Pill>q: <code>{h.q}</code></Pill>}
              {h.severities && <Pill>{h.severities.join(' / ')}</Pill>}
              {h.must_have_kev && <Pill color="var(--severity-critical)">KEV</Pill>}
              {h.must_have_poc && <Pill color="var(--severity-high)">has PoC</Pill>}
              {h.min_epss_percentile != null && <Pill>EPSS ≥ {(h.min_epss_percentile * 100).toFixed(0)}%</Pill>}
              {h.only_my_assets && <Pill color="var(--accent-teal)">my assets only</Pill>}
            </div>
            <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>
              Last evaluated {fmtDate(h.last_evaluated_at)} · created {fmtDate(h.created_at)}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
