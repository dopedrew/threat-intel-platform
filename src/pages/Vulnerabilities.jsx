import React, { useState, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { SeverityBadge, KevBadge } from '../components/Badges';
import { useApi } from '../hooks/useApi';

const BASE = import.meta.env.VITE_API_BASE || '';
const PAGE_SIZE = 50;

const SORTS = [
  { value: 'priority', label: 'Priority (KEV+exploit+EPSS)' },
  { value: 'cvss',     label: 'CVSS' },
  { value: 'epss',     label: 'EPSS' },
  { value: 'date',     label: 'Published date' },
  { value: 'exploit',  label: 'Has exploit' },
];

function buildUrl({ page, search, severity, kev, hasExploit, sort }) {
  const params = new URLSearchParams({
    limit: PAGE_SIZE,
    offset: page * PAGE_SIZE,
    sort,
  });
  if (search)            params.set('q', search);
  if (severity)          params.set('severity', severity);
  if (kev !== '')        params.set('kev', kev);
  if (hasExploit === 'true') params.set('has_exploit', 'true');
  return `${BASE}/api/vulns?${params}`;
}

export default function Vulnerabilities() {
  const { data: stats } = useApi('/api/vulns/stats');

  const [rows, setRows] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const [page, setPage] = useState(0);
  const [search, setSearch]         = useState('');
  const [severity, setSeverity]     = useState('');
  const [kev, setKev]               = useState('');
  const [hasExploit, setHasExploit] = useState('');
  const [sort, setSort]             = useState('priority');

  const fetchRows = useCallback(async (params) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(buildUrl(params));
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setRows(await res.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    fetchRows({ page: 0, search: '', severity: '', kev: '', hasExploit: '', sort: 'priority' });
  }, [fetchRows]);

  const apply = () => { setPage(0); fetchRows({ page: 0, search, severity, kev, hasExploit, sort }); };
  const handleKey = (e) => { if (e.key === 'Enter') apply(); };

  const total = Number(stats?.total ?? 0);
  const totalPages = Math.ceil(total / PAGE_SIZE);
  const hasNext = rows?.length === PAGE_SIZE;
  const hasPrev = page > 0;

  const goPage = (p) => { setPage(p); fetchRows({ page: p, search, severity, kev, hasExploit, sort }); };

  const fmtPct = (x) => x == null ? '—' : `${(Number(x) * 100).toFixed(1)}%`;

  return (
    <div className="page">
      <div className="page-title">Vulnerabilities</div>
      <div className="page-subtitle">
        {total ? `${total.toLocaleString()} vulnerabilities tracked` : 'Loading…'}
      </div>

      <div className="card">
        <div className="card-header">
          <div className="toolbar" style={{ flexWrap: 'wrap', gap: 8 }}>
            <input
              className="search-input"
              placeholder="Search CVE ID, vendor, or description…"
              value={search}
              onChange={e => setSearch(e.target.value)}
              onKeyDown={handleKey}
              style={{ minWidth: 240, flex: 1 }}
            />
            <select className="filter-select" value={sort} onChange={e => { setSort(e.target.value); setPage(0); fetchRows({ page: 0, search, severity, kev, hasExploit, sort: e.target.value }); }}>
              {SORTS.map(s => <option key={s.value} value={s.value}>Sort: {s.label}</option>)}
            </select>
            <select className="filter-select" value={severity} onChange={e => setSeverity(e.target.value)}>
              <option value="">All severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
            <select className="filter-select" value={kev} onChange={e => setKev(e.target.value)}>
              <option value="">KEV: any</option>
              <option value="true">KEV only</option>
            </select>
            <select className="filter-select" value={hasExploit} onChange={e => setHasExploit(e.target.value)}>
              <option value="">Exploit: any</option>
              <option value="true">Has public PoC</option>
            </select>
            <button className="btn" onClick={apply}>Apply</button>
          </div>
        </div>

        {error && <div className="error-box">⚠ {error}</div>}

        {loading ? (
          <div className="loading"><div className="spinner" /> Loading…</div>
        ) : !rows?.length ? (
          <div className="empty">No vulnerabilities found.</div>
        ) : (
          <>
            <div className="table-wrap">
              <table className="table-cards">
                <thead>
                  <tr>
                    <th>CVE ID</th>
                    <th>Sev</th>
                    <th>CVSS</th>
                    <th>EPSS</th>
                    <th>Exploit</th>
                    <th>Vendor / Product</th>
                    <th>Description</th>
                    <th>Published</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((v) => (
                    <tr key={v.cve_id}>
                      <td data-label="CVE">
                        <Link to={`/vulns/${v.cve_id}`}
                              style={{ fontFamily: 'monospace', fontSize: 12, fontWeight: 600,
                                       color: 'var(--accent-blue)', textDecoration: 'none' }}>
                          {v.cve_id}
                        </Link>
                        {v.kev && <KevBadge />}
                      </td>
                      <td data-label="Severity"><SeverityBadge severity={v.severity} /></td>
                      <td className="muted" data-label="CVSS">{v.cvss_score ?? '—'}</td>
                      <td className="muted" data-label="EPSS" style={{ fontSize: 11 }}>{fmtPct(v.epss_score)}</td>
                      <td data-label="Exploit" style={{ fontSize: 10 }}>
                        {v.has_metasploit_module && <span title="Metasploit module" style={{ color:'var(--severity-critical)', marginRight:3 }}>MSF</span>}
                        {v.has_exploit_db && <span title="ExploitDB" style={{ color:'var(--severity-high)' }}>EDB</span>}
                        {!v.has_public_poc && <span style={{ color:'var(--text-muted)' }}>—</span>}
                        {v.has_public_poc && !v.has_metasploit_module && !v.has_exploit_db && <span title="Trickest PoC" style={{ color:'var(--severity-medium)' }}>PoC</span>}
                      </td>
                      <td className="muted" data-label="Vendor / Product" style={{ whiteSpace: 'nowrap' }}>
                        {[v.vendor, v.product].filter(Boolean).join(' / ') || '—'}
                      </td>
                      <td data-label="Description" style={{ maxWidth: 340, color: 'var(--text-secondary)', fontSize: 12 }}>
                        {v.description ? v.description.slice(0, 120) + (v.description.length > 120 ? '…' : '') : '—'}
                      </td>
                      <td className="muted" data-label="Published">
                        {v.published_at ? new Date(v.published_at).toLocaleDateString() : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {(hasPrev || hasNext) && (
              <div className="pagination">
                <button className="btn" onClick={() => goPage(page - 1)} disabled={!hasPrev}>← Prev</button>
                <span>
                  Page {page + 1}{totalPages > 0 ? ` of ${totalPages}` : ''} — {total.toLocaleString()} total
                </span>
                <button className="btn" onClick={() => goPage(page + 1)} disabled={!hasNext}>Next →</button>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
