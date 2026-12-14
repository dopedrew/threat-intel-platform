import React from 'react';
import { useApi } from '../hooks/useApi';

const GRADE = { A: '#10b981', B: '#84cc16', C: '#fbbf24', D: '#fb923c', F: '#ef4444' };
const STATUS = { done: '#10b981', queued: '#fbbf24', processing: '#60a5fa', error: '#ef4444', no_data: '#94a3b8' };
const fmt = (x) => (x ? new Date(x).toLocaleString() : '—');

export default function Assessments() {
  const { data, loading, error } = useApi('/api/assessments');
  const rows = data || [];

  const done = rows.filter((r) => r.status === 'done').length;
  const review = rows.filter((r) => r.review_only && r.status === 'done').length;

  return (
    <div className="page">
      <div className="page-title">Exposure Assessments</div>
      <div className="page-subtitle">
        Scorecard submissions and results — public lead-magnet domains and client collector uploads.
        {rows.length > 0 && ` · ${rows.length} total, ${done} completed, ${review} collector (review-first).`}
      </div>

      {loading && <p className="muted">Loading…</p>}
      {error && <p style={{ color: '#ef4444' }}>Error: {error}</p>}
      {!loading && !error && rows.length === 0 && (
        <div className="card"><p className="muted">No assessments yet. Submissions from the public scorecard form and client collector uploads will appear here.</p></div>
      )}

      {rows.length > 0 && (
        <div className="table-wrap">
          <table className="table-cards">
            <thead>
              <tr>
                <th>Date</th><th>Organization</th><th>Domain / Host</th><th>Type</th>
                <th>Grade</th><th>Score</th><th>KEV</th><th>Critical</th><th>Findings</th><th>Status</th><th>Contact</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id}>
                  <td>{fmt(a.created_at)}</td>
                  <td>{a.org || '—'}</td>
                  <td>{a.domain || '—'}</td>
                  <td><span className="badge">{a.review_only ? 'Collector' : 'Domain'}</span></td>
                  <td>{a.grade ? <span style={{ fontWeight: 700, color: GRADE[a.grade] || '#94a3b8' }}>{a.grade}</span> : '—'}</td>
                  <td>{a.score ?? '—'}</td>
                  <td>{a.kev ?? '—'}</td>
                  <td>{a.critical ?? '—'}</td>
                  <td>{a.finding_count ?? '—'}</td>
                  <td><span style={{ color: STATUS[a.status] || '#94a3b8', fontWeight: 600 }}>{a.status}</span></td>
                  <td className="muted">{a.email || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
