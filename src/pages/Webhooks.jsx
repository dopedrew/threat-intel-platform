import React, { useEffect, useState } from 'react';

const BASE = import.meta.env.VITE_API_BASE || '';

function fmtDate(x) { return x ? new Date(x).toLocaleString() : '—'; }

const EVENT_TYPES = ['priority_alert', 'hunt_match', 'incident_created'];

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

export default function Webhooks() {
  const [hooks, setHooks] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [token, setToken] = useState(() => localStorage.getItem('cti_api_token') || '');
  const [showCreate, setShowCreate] = useState(false);
  const [draft, setDraft] = useState({
    name: '', url: '', event_types: [], generateSecret: true, notes: '',
  });
  const [showSecret, setShowSecret] = useState(null);

  function saveToken(v) {
    setToken(v);
    if (v) localStorage.setItem('cti_api_token', v);
    else   localStorage.removeItem('cti_api_token');
  }

  async function authedFetch(path, init = {}) {
    if (!token) throw new Error('master API token required');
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

  async function load() {
    if (!token) {
      setError('Webhooks management requires master token. Paste it above.');
      setLoading(false);
      return;
    }
    setLoading(true); setError(null);
    try {
      setHooks(await authedFetch('/api/admin/webhooks'));
    } catch (e) { setError(e.message); }
    finally    { setLoading(false); }
  }
  useEffect(() => { load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [token]);

  async function create() {
    try {
      const body = {
        name: draft.name.trim(),
        url: draft.url.trim(),
        event_types: draft.event_types,
        secret: draft.generateSecret,
        notes: draft.notes.trim() || null,
      };
      if (!body.name || !body.url || !body.event_types.length) {
        throw new Error('name, url, and at least one event type required');
      }
      const created = await authedFetch('/api/admin/webhooks', { method: 'POST', body: JSON.stringify(body) });
      if (created.secret) setShowSecret({ name: created.name, secret: created.secret });
      setShowCreate(false);
      setDraft({ name: '', url: '', event_types: [], generateSecret: true, notes: '' });
      load();
    } catch (e) { alert(e.message); }
  }

  async function toggleEnabled(h) {
    try {
      await authedFetch(`/api/admin/webhooks/${h.id}`, { method: 'PUT', body: JSON.stringify({ enabled: !h.enabled }) });
      load();
    } catch (e) { alert(e.message); }
  }

  async function remove(h) {
    if (!confirm(`Delete webhook "${h.name}"?`)) return;
    try {
      await authedFetch(`/api/admin/webhooks/${h.id}`, { method: 'DELETE' });
      load();
    } catch (e) { alert(e.message); }
  }

  function toggleEvent(e) {
    setDraft(d => ({
      ...d, event_types: d.event_types.includes(e)
        ? d.event_types.filter(x => x !== e)
        : [...d.event_types, e],
    }));
  }

  return (
    <div className="page">
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom: 4 }}>
        <div>
          <div className="page-title">🔔 Webhooks</div>
          <div className="page-subtitle">
            Outgoing HTTP callbacks. Fired on alert events; HMAC-SHA256 signed via X-CTI-Signature.
          </div>
        </div>
        <button className="btn" onClick={() => setShowCreate(s => !s)} disabled={!token}>
          {showCreate ? 'Cancel' : '+ New webhook'}
        </button>
      </div>

      {/* Token input */}
      <div className="card" style={{ marginBottom: 16, padding: 12 }}>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12 }}>
          <span style={{ color: 'var(--text-muted)' }}>Master token:</span>
          <input
            type="password"
            placeholder="Bearer token (master only — admin endpoints)"
            value={token}
            onChange={e => saveToken(e.target.value)}
            style={{ flex: 1, padding: 6, fontFamily: 'monospace' }}
          />
          {token && <span style={{ color: 'var(--severity-low)' }}>✓ saved</span>}
        </div>
      </div>

      {/* One-time secret display after create */}
      {showSecret && (
        <div className="card" style={{ marginBottom: 16, padding: 14, borderLeft: '3px solid var(--severity-medium)' }}>
          <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>
            🔑 Webhook signing secret for {showSecret.name} — shown ONCE
          </div>
          <code style={{ fontSize: 12, padding: 8, background: 'var(--bg-secondary)', display: 'block', wordBreak: 'break-all' }}>
            {showSecret.secret}
          </code>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 6 }}>
            Verify on receiver: HMAC-SHA256 of request body, hex-encoded, compared to <code>X-CTI-Signature: sha256=…</code>
          </div>
          <button className="btn" onClick={() => setShowSecret(null)} style={{ marginTop: 8, fontSize: 11 }}>I saved it</button>
        </div>
      )}

      {showCreate && (
        <div className="card" style={{ marginBottom: 16, padding: 16 }}>
          <div className="card-title" style={{ marginBottom: 10 }}>Create webhook</div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 10, fontSize: 12 }}>
            <label>
              <div style={{ marginBottom: 4 }}>Name *</div>
              <input value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })}
                     style={{ width: '100%', padding: 6 }} placeholder="e.g. slack-soc-channel" />
            </label>
            <label>
              <div style={{ marginBottom: 4 }}>URL *</div>
              <input value={draft.url} onChange={e => setDraft({ ...draft, url: e.target.value })}
                     style={{ width: '100%', padding: 6, fontFamily: 'monospace' }}
                     placeholder="https://hooks.slack.com/..." />
            </label>
            <div style={{ gridColumn: '1 / -1' }}>
              <div style={{ marginBottom: 4 }}>Event types *</div>
              <div>
                {EVENT_TYPES.map(e => (
                  <label key={e} style={{ marginRight: 14, fontSize: 11 }}>
                    <input type="checkbox" checked={draft.event_types.includes(e)} onChange={() => toggleEvent(e)} /> {e}
                  </label>
                ))}
              </div>
            </div>
            <label style={{ gridColumn: '1 / -1', display: 'flex', alignItems: 'center', gap: 6 }}>
              <input type="checkbox" checked={draft.generateSecret}
                     onChange={e => setDraft({ ...draft, generateSecret: e.target.checked })} />
              Generate HMAC-SHA256 signing secret (recommended — shown once)
            </label>
            <label style={{ gridColumn: '1 / -1' }}>
              <div style={{ marginBottom: 4 }}>Notes</div>
              <input value={draft.notes} onChange={e => setDraft({ ...draft, notes: e.target.value })}
                     style={{ width: '100%', padding: 6 }} placeholder="optional" />
            </label>
          </div>
          <div style={{ marginTop: 12, display: 'flex', gap: 8 }}>
            <button className="btn" onClick={create}>Create</button>
            <button className="btn" onClick={() => setShowCreate(false)}
                    style={{ background: 'transparent' }}>Cancel</button>
          </div>
        </div>
      )}

      {error  && <div className="error-box">⚠ {error}</div>}
      {loading && <div className="loading"><div className="spinner" /> Loading…</div>}

      {!loading && !hooks.length && !error && (
        <div className="card" style={{ padding: 30, textAlign: 'center', color: 'var(--text-muted)' }}>
          No webhooks configured.
        </div>
      )}

      {!loading && hooks.map(h => (
        <div key={h.id} className="card" style={{ marginBottom: 12 }}>
          <div className="card-header">
            <div>
              <span className="card-title">{h.name}</span>
              {h.enabled ? <Pill color="var(--severity-low)">enabled</Pill> : <Pill>disabled</Pill>}
              {h.has_secret ? <Pill color="var(--accent-teal)">signed</Pill> : <Pill color="var(--severity-medium)">unsigned</Pill>}
              <Pill color="var(--accent-blue)">{h.fire_count} fires</Pill>
              {h.last_status && <Pill color={h.last_status >= 400 ? 'var(--severity-critical)' : 'var(--severity-low)'}>
                last: HTTP {h.last_status}</Pill>}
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
            <div style={{ marginBottom: 6 }}>
              <span style={{ color: 'var(--text-muted)' }}>URL:</span>{' '}
              <code style={{ wordBreak: 'break-all' }}>{h.url}</code>
            </div>
            <div style={{ marginBottom: 4 }}>
              <span style={{ color: 'var(--text-muted)' }}>Events:</span>{' '}
              {(h.event_types || []).map(e => <Pill key={e}>{e}</Pill>)}
            </div>
            <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>
              Last fired {fmtDate(h.last_fired_at)} · created {fmtDate(h.created_at)}
              {h.last_error && <span style={{ color: 'var(--severity-critical)' }}> · err: {h.last_error}</span>}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
