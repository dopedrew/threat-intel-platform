import React from 'react';
import { useParams, Link } from 'react-router-dom';
import { useApi } from '../hooks/useApi';
import { SeverityBadge, KevBadge } from '../components/Badges';
import Annotations from '../components/Annotations';

function fmtPct(x) { return x == null ? '—' : `${(Number(x) * 100).toFixed(1)}%`; }
function fmtDate(x) { return x ? new Date(x).toLocaleDateString() : '—'; }

function Section({ title, count, children }) {
  return (
    <div className="card" style={{ margin: '0 0 16px 0' }}>
      <div className="card-header">
        <span className="card-title">{title}</span>
        {count != null && (
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{count}</span>
        )}
      </div>
      <div style={{ padding: 16 }}>{children}</div>
    </div>
  );
}

function Pill({ children, color }) {
  return (
    <span className="badge" style={{
      fontSize: 10,
      marginRight: 4,
      marginBottom: 4,
      display: 'inline-block',
      background: color ? `${color}22` : 'var(--bg-secondary)',
      color: color || 'var(--text-secondary)',
      border: color ? `1px solid ${color}44` : '1px solid var(--border)',
      padding: '2px 6px',
      borderRadius: 4,
    }}>{children}</span>
  );
}

export default function VulnDetail() {
  const { cve_id } = useParams();
  const { data, loading, error } = useApi(`/api/vulns/${cve_id}/detail`);

  if (loading) return <div className="page"><div className="loading"><div className="spinner" /> Loading…</div></div>;
  if (error)   return <div className="page"><div className="error-box">⚠ {error}</div></div>;
  if (!data)   return null;

  const { vulnerability: v, cwes, techniques, sigmaRules, threatActors, assets, patchTracker, ipClassifications } = data;

  return (
    <div className="page">
      <div style={{ marginBottom: 4 }}>
        <Link to="/vulns" style={{ fontSize: 12, color: 'var(--accent-blue)' }}>← All vulnerabilities</Link>
      </div>
      <div className="page-title" style={{ fontFamily: 'monospace' }}>
        {v.cve_id} {v.kev && <KevBadge />}
      </div>
      <div className="page-subtitle">
        {[v.vendor, v.product].filter(Boolean).join(' / ') || 'unknown product'} ·{' '}
        published {fmtDate(v.published_at)} · last updated {fmtDate(v.updated_at)}
      </div>

      {/* KPI strip */}
      <div className="kpi-grid kpi-grid-6" style={{ marginBottom: 16 }}>
        <div className="kpi-card">
          <div className="kpi-label">Severity</div>
          <div className="kpi-value"><SeverityBadge severity={v.severity} /></div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">CVSS</div>
          <div className="kpi-value">{v.cvss_score ?? '—'}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">EPSS score</div>
          <div className="kpi-value" style={{ color: 'var(--severity-medium)' }}>{fmtPct(v.epss_score)}</div>
          <div className="kpi-sub">pct {fmtPct(v.epss_percentile)}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">KEV</div>
          <div className="kpi-value" style={{ color: v.kev ? 'var(--severity-critical)' : 'var(--text-muted)' }}>
            {v.kev ? 'Listed' : '—'}
          </div>
          {v.kev && <div className="kpi-sub">added {fmtDate(v.added_to_kev)}</div>}
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Public PoC</div>
          <div className="kpi-value" style={{ color: v.has_public_poc ? 'var(--severity-high)' : 'var(--text-muted)' }}>
            {v.has_public_poc ? 'Yes' : 'No'}
          </div>
          <div className="kpi-sub">
            {v.has_metasploit_module && 'MSF '}
            {v.has_exploit_db && 'EDB'}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Your assets affected</div>
          <div className="kpi-value" style={{ color: assets.length ? 'var(--severity-critical)' : 'var(--text-muted)' }}>
            {assets.length}
          </div>
        </div>
      </div>

      <Annotations kind="cve" id={v.cve_id} />

      <Section title="Description">
        <div style={{ fontSize: 13, lineHeight: 1.6, color: 'var(--text-primary)' }}>
          {v.description || '—'}
        </div>
        {v.required_action && (
          <div style={{ marginTop: 12, padding: 10, background: 'var(--bg-secondary)', borderRadius: 4, fontSize: 12 }}>
            <strong>CISA required action:</strong> {v.required_action}
            {v.due_date && <span style={{ marginLeft: 8, color: 'var(--severity-medium)' }}>(due {fmtDate(v.due_date)})</span>}
          </div>
        )}
      </Section>

      {assets.length > 0 && (
        <Section title="🎯 Affects your assets" count={assets.length}>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Asset</th><th>Crit</th><th>Env</th><th>Match</th></tr></thead>
              <tbody>
                {assets.map(a => (
                  <tr key={a.id}>
                    <td style={{ fontSize: 13, fontWeight: 600 }}>{a.name}</td>
                    <td><Pill color={
                      a.criticality === 'critical' ? 'var(--severity-critical)' :
                      a.criticality === 'high'     ? 'var(--severity-high)' :
                      a.criticality === 'medium'   ? 'var(--severity-medium)' : null
                    }>{a.criticality}</Pill></td>
                    <td className="muted">{a.environment || '—'}</td>
                    <td className="muted" style={{ fontSize: 11 }}>{a.match_type} ({a.confidence})</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {cwes.length > 0 && (
        <Section title="Weakness types (CWE)" count={cwes.length}>
          <div>{cwes.map(c => (
            <Link key={c.id} to={`/cwe/${c.id}`} style={{ textDecoration: 'none' }}>
              <Pill>{c.id} — {c.name}</Pill>
            </Link>
          ))}</div>
        </Section>
      )}

      {techniques.length > 0 && (
        <Section title="MITRE ATT&CK techniques" count={techniques.length}>
          <div>{techniques.map(t => (
            <Pill key={t.technique_id}>
              <strong>{t.technique_id}</strong> — {t.name}
            </Pill>
          ))}</div>
        </Section>
      )}

      {sigmaRules.length > 0 && (
        <Section title="🛡 Sigma detection rules" count={`${sigmaRules.length} via shared techniques`}>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Level</th><th>Title</th><th>Via technique</th></tr></thead>
              <tbody>
                {sigmaRules.slice(0, 25).map(r => (
                  <tr key={r.id}>
                    <td><Pill color={
                      r.level === 'critical' ? 'var(--severity-critical)' :
                      r.level === 'high'     ? 'var(--severity-high)' :
                      r.level === 'medium'   ? 'var(--severity-medium)' : null
                    }>{r.level || '—'}</Pill></td>
                    <td style={{ fontSize: 12 }}>{r.title}</td>
                    <td className="muted" style={{ fontSize: 11 }}>{(r.via_techniques || []).slice(0, 3).join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {threatActors.length > 0 && (
        <Section title="🎭 Threat actors using related techniques" count={threatActors.length}>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Actor</th><th>Origin</th><th>Motivation</th><th>Shared TTPs</th><th>Last seen</th></tr></thead>
              <tbody>
                {threatActors.map(a => (
                  <tr key={a.id}>
                    <td style={{ fontWeight: 600, fontSize: 13 }}>{a.name}</td>
                    <td className="muted">{a.origin || '—'}</td>
                    <td>{a.motivation && <Pill>{a.motivation}</Pill>}</td>
                    <td className="muted">{a.shared_techniques}</td>
                    <td className="muted">{fmtDate(a.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {patchTracker.length > 0 && (
        <Section title="🩹 Patch tracker" count={patchTracker.length}>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Status</th><th>Priority</th><th>Assigned</th><th>Notes</th><th>Patched</th></tr></thead>
              <tbody>
                {patchTracker.map(p => (
                  <tr key={p.id}>
                    <td><Pill>{p.status}</Pill></td>
                    <td><Pill>{p.priority}</Pill></td>
                    <td>{p.assigned_to || '—'}</td>
                    <td style={{ fontSize: 12 }}>{p.notes || '—'}</td>
                    <td className="muted">{fmtDate(p.patched_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {Array.isArray(v.exploit_refs) && v.exploit_refs.length > 0 && (
        <Section title="💣 Exploit references" count={v.exploit_refs.length}>
          <div style={{ fontSize: 12, lineHeight: 1.7 }}>
            {v.exploit_refs.slice(0, 30).map((ref, i) => (
              <div key={i} style={{ marginBottom: 4 }}>
                <Pill color={
                  ref.type === 'metasploit' ? 'var(--severity-critical)' :
                  ref.type === 'exploit-db' ? 'var(--severity-high)' :
                  'var(--severity-medium)'
                }>{ref.type}</Pill>
                {ref.url ? (
                  <a href={ref.url} target="_blank" rel="noreferrer" style={{ color: 'var(--accent-blue)' }}>
                    {ref.title || ref.name || ref.url}
                  </a>
                ) : (ref.title || ref.name || '—')}
              </div>
            ))}
            {v.exploit_refs.length > 30 && (
              <div className="muted" style={{ marginTop: 8, fontSize: 11 }}>
                + {v.exploit_refs.length - 30} more refs
              </div>
            )}
          </div>
        </Section>
      )}

      {ipClassifications.length > 0 && (
        <Section title="Linked IP classifications" count={ipClassifications.length}>
          <div className="table-wrap">
            <table>
              <thead><tr><th>IP</th><th>Source</th><th>Classification</th><th>Score</th><th>Country</th></tr></thead>
              <tbody>
                {ipClassifications.map(c => (
                  <tr key={`${c.source}-${c.ip}`}>
                    <td style={{ fontFamily: 'monospace' }}>{c.ip}</td>
                    <td className="muted">{c.source}</td>
                    <td><Pill color={
                      c.classification === 'malicious'  ? 'var(--severity-critical)' :
                      c.classification === 'suspicious' ? 'var(--severity-high)' :
                      'var(--severity-low)'
                    }>{c.classification}</Pill></td>
                    <td className="muted">{c.score ?? '—'}</td>
                    <td className="muted">{c.country_code || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}
    </div>
  );
}
