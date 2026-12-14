import React, { useState } from 'react';

const BASE = import.meta.env.VITE_API_BASE || '';

function useFeed(type, source, limit) {
  const [data, setData] = React.useState(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit });
      if (type)   params.set('type', type);
      if (source) params.set('source', source);
      const res = await fetch(`${BASE}/api/feed?${params}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setData(await res.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [type, source, limit]);

  React.useEffect(() => { load(); }, [load]);
  return { data, loading, error };
}

function dotClass(type) {
  if (!type) return '';
  const t = type.toLowerCase();
  if (t.includes('vuln') || t.includes('cve')) return 'vuln';
  if (t.includes('actor') || t.includes('apt')) return 'actor';
  if (t.includes('incident')) return 'incident';
  if (t.includes('critical')) return 'critical';
  return '';
}

function severityClass(sev) {
  if (!sev) return '';
  const s = sev.toUpperCase();
  if (s === 'CRITICAL') return 'badge-critical';
  if (s === 'HIGH')     return 'badge-high';
  if (s === 'MEDIUM')   return 'badge-medium';
  return 'badge-info';
}

export default function Feed() {
  const [type, setType]     = useState('');
  const [source, setSource] = useState('');
  const [limit, setLimit]   = useState(50);
  const { data, loading, error } = useFeed(type, source, limit);

  const items = Array.isArray(data) ? data : [];

  return (
    <div className="page">
      <div className="page-title">Intelligence Feed</div>
      <div className="page-subtitle">
        {items.length > 0 ? `${items.length.toLocaleString()} items` : 'Timeline of incoming threat intelligence'}
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div className="toolbar">
            <select className="filter-select" value={type} onChange={e => setType(e.target.value)}>
              <option value="">All Types</option>
              <option value="vulnerability">Vulnerability</option>
              <option value="malware">Malware</option>
              <option value="url">URL</option>
              <option value="hash">Hash</option>
              <option value="advisory">Advisory</option>
            </select>
            <select className="filter-select" value={source} onChange={e => setSource(e.target.value)}>
              <option value="">All Sources</option>
              <option value="ThreatFox">ThreatFox</option>
              <option value="MalwareBazaar">MalwareBazaar</option>
              <option value="URLhaus">URLhaus</option>
              <option value="GitHub Advisory">GitHub Advisory</option>
              <option value="NVD">NVD</option>
            </select>
            <select className="filter-select" value={limit} onChange={e => setLimit(Number(e.target.value))}>
              <option value={25}>25 items</option>
              <option value={50}>50 items</option>
              <option value={100}>100 items</option>
            </select>
          </div>
        </div>
      </div>

      {error && <div className="error-box">⚠ {error}</div>}

      {loading ? (
        <div className="loading"><div className="spinner" /> Loading feed…</div>
      ) : !items.length ? (
        <div className="empty">No feed items found.</div>
      ) : (
        <div className="card">
          <div className="feed-list">
            {items.map((item, i) => (
              <div className="feed-item" key={item.id ?? i}>
                <div className="feed-timeline">
                  <div className={`feed-dot ${dotClass(item.type)}`} />
                  {i < items.length - 1 && <div className="feed-line" />}
                </div>
                <div className="feed-content">
                  <div className="feed-title">
                    {item.title || item.ref_id || item.name || 'Untitled'}
                    {item.type && (
                      <span className="badge badge-info" style={{ marginLeft: 8 }}>{item.type}</span>
                    )}
                    {item.severity && (
                      <span className={`badge ${severityClass(item.severity)}`} style={{ marginLeft: 4 }}>
                        {item.severity}
                      </span>
                    )}
                  </div>
                  {item.description ? (
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)', margin: '4px 0 6px' }}>
                      {item.description.slice(0, 200)}{item.description.length > 200 ? '…' : ''}
                    </div>
                  ) : null}
                  <div className="feed-meta">
                    {item.source && <span>📡 {item.source}</span>}
                    {item.tags?.length > 0 && (
                      <span>🏷 {Array.isArray(item.tags) ? item.tags.slice(0,3).join(', ') : item.tags}</span>
                    )}
                    {item.occurred_at && (
                      <span>🕐 {new Date(item.occurred_at).toLocaleString()}</span>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
