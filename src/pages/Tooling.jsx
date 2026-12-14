import React, { useState, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '../hooks/useApi';

// Three scopes, because the table holds two very different populations: a small
// watchlist of frameworks in the news right now, and ATT&CK's 842-strong back
// catalogue. Watched is the default; the library is there when you go looking.
const SCOPES = [
  { key: 'watched',   label: 'Watched',        query: '?watched=1' },
  { key: 'emerging',  label: 'Emerging',       query: '?source=watchlist' },
  { key: 'all',       label: 'Full ATT&CK library', query: '' },
];

function fmtDate(x) { return x ? new Date(x).toLocaleDateString() : '—'; }

export default function Tooling() {
  const [scope, setScope] = useState('watched');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('activity');

  const active = SCOPES.find(s => s.key === scope) || SCOPES[0];
  const { data, loading, error } = useApi(`/api/tooling${active.query}`);

  const tools = useMemo(() => {
    let list = Array.isArray(data) ? data : [];
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(t =>
        (t.name || '').toLowerCase().includes(q) ||
        (t.attack_id || '').toLowerCase().includes(q) ||
        (Array.isArray(t.aliases) ? t.aliases.join(' ') : '').toLowerCase().includes(q)
      );
    }
    const by = {
      activity:   (a, b) => (b.feed_count || 0) - (a.feed_count || 0),
      recent:     (a, b) => new Date(b.last_seen || 0) - new Date(a.last_seen || 0),
      techniques: (a, b) => (b.technique_count || 0) - (a.technique_count || 0),
      actors:     (a, b) => (b.actor_count + b.comention_count) - (a.actor_count + a.comention_count),
      name:       (a, b) => (a.name || '').localeCompare(b.name || ''),
    }[sortBy];
    return by ? [...list].sort(by) : list;
  }, [data, search, sortBy]);

  const kindClass = (kind) => kind === 'framework' ? 'badge badge-critical'
    : kind === 'tool' ? 'badge badge-info' : 'badge';

  return (
    <div className="page">
      <div className="page-title">Tooling</div>
      <div className="page-subtitle">
        {tools.length > 0
          ? `${tools.length.toLocaleString()} ${scope === 'all' ? 'tools and malware families' : 'tracked'}`
          : 'Offensive tooling, frameworks and malware families'}
      </div>

      {error && <div className="error-box">⚠ {error}</div>}

      <div style={{ display: 'flex', gap: 12, marginBottom: 16, flexWrap: 'wrap' }}>
        <select
          value={scope}
          onChange={e => setScope(e.target.value)}
          style={{
            padding: '8px 12px', borderRadius: 8,
            background: 'var(--bg-card)', border: '1px solid var(--border)',
            color: 'var(--text)', fontSize: 13
          }}
        >
          {SCOPES.map(s => <option key={s.key} value={s.key}>{s.label}</option>)}
        </select>
        <input
          type="text"
          placeholder="Filter by name, alias or ATT&CK id…"
          value={search}
          onChange={e => setSearch(e.target.value)}
          style={{
            flex: 1, minWidth: 200, padding: '8px 12px', borderRadius: 8,
            background: 'var(--bg-card)', border: '1px solid var(--border)',
            color: 'var(--text)', fontSize: 13
          }}
        />
        <select
          value={sortBy}
          onChange={e => setSortBy(e.target.value)}
          style={{
            padding: '8px 12px', borderRadius: 8,
            background: 'var(--bg-card)', border: '1px solid var(--border)',
            color: 'var(--text)', fontSize: 13
          }}
        >
          <option value="activity">Sort: Feed mentions</option>
          <option value="recent">Sort: Last seen</option>
          <option value="techniques">Sort: Technique count</option>
          <option value="actors">Sort: Actor count</option>
          <option value="name">Sort: Name</option>
        </select>
      </div>

      <div className="card">
        {loading ? (
          <div className="loading"><div className="spinner" /> Loading…</div>
        ) : !tools.length ? (
          <div className="empty">No tooling matches that filter.</div>
        ) : (
          <div className="table-wrap">
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind</th>
                  <th>ATT&CK</th>
                  <th>Actors</th>
                  <th>TTPs</th>
                  <th>Feed</th>
                  <th>Last Seen</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {tools.map((t, i) => (
                  <tr key={t.id ?? i}>
                    <td data-label="Name" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                      <Link to={`/tooling/${t.id}`} style={{ color: 'var(--accent-blue)', textDecoration: 'none' }}>
                        {t.name || '—'}
                      </Link>
                    </td>
                    <td data-label="Kind">
                      <span className={kindClass(t.kind)}>{t.kind}</span>
                    </td>
                    <td data-label="ATT&CK" className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {t.attack_id || <span title="Not catalogued by MITRE">—</span>}
                    </td>
                    <td data-label="Actors" style={{ textAlign: 'center', whiteSpace: 'nowrap' }}>
                      {t.actor_count > 0 && (
                        <span className="badge badge-warning" title={`${t.actor_count} attributed by MITRE`}>
                          {t.actor_count}
                        </span>
                      )}
                      {t.comention_count > 0 && (
                        <span className="badge" title={`${t.comention_count} co-mentioned in the feed (a lead, not attribution)`}
                              style={{ marginLeft: t.actor_count > 0 ? 4 : 0, opacity: 0.75 }}>
                          +{t.comention_count}
                        </span>
                      )}
                      {!t.actor_count && !t.comention_count && <span className="muted">—</span>}
                    </td>
                    <td data-label="TTPs" style={{ textAlign: 'center' }}>
                      {t.technique_count
                        ? <span className="badge badge-info">{t.technique_count}</span>
                        : <span className="muted">—</span>}
                    </td>
                    <td data-label="Feed" style={{ textAlign: 'right', fontFamily: 'monospace', fontSize: 12 }}
                        title={t.feed_count ? 'Intel feed items mentioning this tool' : 'Feed count is only refreshed for watched tooling'}>
                      {t.feed_count ? t.feed_count.toLocaleString() : <span className="muted">—</span>}
                    </td>
                    <td data-label="Last Seen" className="muted" style={{ whiteSpace: 'nowrap' }}>
                      {fmtDate(t.last_seen)}
                    </td>
                    <td data-label="Description" style={{ maxWidth: 280, fontSize: 12, color: 'var(--text-secondary)' }}>
                      {t.description ? t.description.slice(0, 100) + (t.description.length > 100 ? '…' : '') : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
