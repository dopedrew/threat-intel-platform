import React, { useState, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '../hooks/useApi';

export default function ThreatActors() {
  const { data, loading, error } = useApi('/api/actors');
  const [sortBy, setSortBy] = useState('techniques');
  const [search, setSearch] = useState('');

  const actors = useMemo(() => {
    let list = Array.isArray(data) ? data : [];
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(a =>
        (a.name || '').toLowerCase().includes(q) ||
        (Array.isArray(a.aliases) ? a.aliases.join(' ') : (a.aliases || '')).toLowerCase().includes(q) ||
        (a.origin || '').toLowerCase().includes(q)
      );
    }
    if (sortBy === 'techniques') return [...list].sort((a, b) => (b.technique_count || 0) - (a.technique_count || 0));
    if (sortBy === 'name') return [...list].sort((a, b) => (a.name || '').localeCompare(b.name || ''));
    return list;
  }, [data, sortBy, search]);

  const techClass = (count) => {
    if (!count) return 'badge';
    if (count >= 20) return 'badge badge-critical';
    if (count >= 10) return 'badge badge-warning';
    return 'badge badge-info';
  };

  return (
    <div className="page">
      <div className="page-title">Threat Actors</div>
      <div className="page-subtitle">
        {actors.length > 0
          ? `${actors.length.toLocaleString()} tracked groups`
          : 'Tracked adversary groups & APTs'}
      </div>

      {error && <div className="error-box">⚠ {error}</div>}

      <div style={{ display: 'flex', gap: 12, marginBottom: 16, flexWrap: 'wrap' }}>
        <input
          type="text"
          placeholder="Search actors, aliases, origin…"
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
          <option value="techniques">Sort: Technique Count</option>
          <option value="name">Sort: Name</option>
        </select>
      </div>

      <div className="card">
        {loading ? (
          <div className="loading"><div className="spinner" /> Loading…</div>
        ) : !actors.length ? (
          <div className="empty">No threat actors loaded yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>ATT&CK</th>
                  <th>Aliases</th>
                  <th>Origin</th>
                  <th>Motivation</th>
                  <th>First Seen</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {actors.map((a, i) => (
                  <tr key={a.id ?? i}>
                    <td data-label="Name" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                      {a.id ? (
                        <Link to={`/actors/${a.id}`} style={{ color: 'var(--accent-blue)', textDecoration: 'none' }}>
                          {a.name || '—'}
                        </Link>
                      ) : (a.name || '—')}
                    </td>
                    <td data-label="ATT&CK" style={{ textAlign: 'center' }}>
                      <span className={techClass(a.technique_count)} title={`${a.technique_count || 0} ATT&CK techniques`}>
                        {a.technique_count || 0}
                      </span>
                    </td>
                    <td data-label="Aliases" className="muted" style={{ fontSize: 12 }}>
                      {Array.isArray(a.aliases) ? a.aliases.join(', ') : (a.aliases || '—')}
                    </td>
                    <td data-label="Origin" className="muted">{a.origin || '—'}</td>
                    <td data-label="Motivation">
                      {a.motivation && (
                        <span className="badge badge-info">{a.motivation}</span>
                      )}
                    </td>
                    <td data-label="First Seen" className="muted" style={{ whiteSpace: 'nowrap' }}>
                      {a.first_seen ? new Date(a.first_seen).toLocaleDateString() : '—'}
                    </td>
                    <td data-label="Description" style={{ maxWidth: 280, fontSize: 12, color: 'var(--text-secondary)' }}>
                      {a.description ? a.description.slice(0, 100) + (a.description.length > 100 ? '…' : '') : '—'}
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
