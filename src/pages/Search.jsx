import React, { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { SeverityBadge, KevBadge } from '../components/Badges';

const BASE = import.meta.env.VITE_API_BASE || '';

function fmtPct(x) { return x == null ? '—' : `${(Number(x) * 100).toFixed(1)}%`; }
function fmtDate(x) { return x ? new Date(x).toLocaleDateString() : '—'; }

export default function Search() {
  const [params, setParams] = useSearchParams();
  const q = params.get('q') || '';
  const [input, setInput] = useState(q);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!q.trim() || q.trim().length < 2) { setData(null); return; }
    let alive = true;
    setLoading(true); setError(null);
    fetch(`${BASE}/api/search?q=${encodeURIComponent(q)}&limit=30`)
      .then(r => r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`)))
      .then(j => { if (alive) setData(j); })
      .catch(e => { if (alive) setError(e.message); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [q]);

  const submit = (e) => { e.preventDefault(); setParams({ q: input }); };

  return (
    <div className="page">
      <div className="page-title">Search</div>
      <div className="page-subtitle">Tooling, CVEs and intel feed items, ranked.</div>

      <form className="card" onSubmit={submit} style={{ padding: 12, marginBottom: 16 }}>
        <input
          className="search-input"
          autoFocus
          placeholder='e.g. "log4j", apache, "supply chain", -windows'
          value={input}
          onChange={e => setInput(e.target.value)}
          style={{ width: '100%', fontSize: 14, padding: '8px 12px' }}
        />
      </form>

      {loading && <div className="loading"><div className="spinner" /> Searching…</div>}
      {error  && <div className="error-box">⚠ {error}</div>}

      {data && (
        <>
          {(data.tooling || []).length > 0 && (
            <div className="card" style={{ margin: '0 0 16px 0' }}>
              <div className="card-header">
                <span className="card-title">Tooling</span>
                <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{data.tooling.length} results</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr><th>Name</th><th>Kind</th><th>ATT&CK</th><th>Feed</th><th>Last seen</th><th>Description</th></tr>
                  </thead>
                  <tbody>
                    {data.tooling.map(t => (
                      <tr key={t.id}>
                        <td style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                          <Link to={`/tooling/${t.id}`} style={{ color: 'var(--accent-blue)', textDecoration: 'none' }}>
                            {t.name}
                          </Link>
                        </td>
                        <td><span className={t.kind === 'framework' ? 'badge badge-critical' : 'badge badge-info'}>{t.kind}</span></td>
                        <td className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>{t.attack_id || '—'}</td>
                        <td className="muted" style={{ textAlign: 'right', fontFamily: 'monospace', fontSize: 12 }}>
                          {t.feed_count ? t.feed_count.toLocaleString() : '—'}
                        </td>
                        <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                          {t.last_seen ? new Date(t.last_seen).toLocaleDateString() : '—'}
                        </td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)', maxWidth: 320 }}>
                          {t.description_snippet || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="card" style={{ margin: '0 0 16px 0' }}>
            <div className="card-header">
              <span className="card-title">Vulnerabilities</span>
              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{data.vulnerabilities.length} results</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>CVE</th><th>Sev</th><th>CVSS</th><th>EPSS</th><th>Vendor / Product</th><th>Snippet</th><th>Pub</th></tr>
                </thead>
                <tbody>
                  {!data.vulnerabilities.length ? (
                    <tr><td colSpan={7} style={{ padding: 20, textAlign: 'center', color: 'var(--text-muted)' }}>No CVE matches.</td></tr>
                  ) : data.vulnerabilities.map(v => (
                    <tr key={v.cve_id}>
                      <td>
                        <Link to={`/vulns/${v.cve_id}`}
                              style={{ fontFamily: 'monospace', fontSize: 12, fontWeight: 600,
                                       color: 'var(--accent-blue)', textDecoration: 'none' }}>
                          {v.cve_id}
                        </Link>
                        {v.kev && <KevBadge />}
                      </td>
                      <td><SeverityBadge severity={v.severity} /></td>
                      <td className="muted">{v.cvss_score ?? '—'}</td>
                      <td className="muted" style={{ fontSize: 11 }}>{fmtPct(v.epss_score)}</td>
                      <td className="muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                        {[v.vendor, v.product].filter(Boolean).join(' / ') || '—'}
                      </td>
                      <td style={{ fontSize: 11, maxWidth: 360, color: 'var(--text-secondary)' }}>
                        {v.description_snippet || '—'}
                      </td>
                      <td className="muted" style={{ fontSize: 11 }}>{fmtDate(v.published_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <span className="card-title">Intel feed</span>
              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{data.intel.length} results</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Source</th><th>Title</th><th>Sev</th><th>When</th></tr></thead>
                <tbody>
                  {!data.intel.length ? (
                    <tr><td colSpan={4} style={{ padding: 20, textAlign: 'center', color: 'var(--text-muted)' }}>No intel matches.</td></tr>
                  ) : data.intel.map(it => (
                    <tr key={it.id}>
                      <td className="muted" style={{ fontSize: 12 }}>{it.source}</td>
                      <td style={{ fontSize: 13 }}>{it.title}</td>
                      <td><SeverityBadge severity={it.severity} /></td>
                      <td className="muted" style={{ fontSize: 11 }}>{fmtDate(it.occurred_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
