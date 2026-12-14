import React from 'react';
import { useParams, Link } from 'react-router-dom';
import { useApi } from '../hooks/useApi';
import { SeverityBadge, KevBadge } from '../components/Badges';
import Annotations from '../components/Annotations';

function fmtDate(x) { return x ? new Date(x).toLocaleDateString() : '—'; }
function fmtPct(x) { return x == null ? '—' : `${(Number(x) * 100).toFixed(1)}%`; }

function Section({ title, count, children }) {
  return (
    <div className="card" style={{ margin: '0 0 16px 0' }}>
      <div className="card-header">
        <span className="card-title">{title}</span>
        {count != null && <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{count}</span>}
      </div>
      <div style={{ padding: 16 }}>{children}</div>
    </div>
  );
}

function Pill({ children, color }) {
  return (
    <span className="badge" style={{
      fontSize: 10, marginRight: 4, marginBottom: 4, display: 'inline-block',
      background: color ? `${color}22` : 'var(--bg-secondary)',
      color: color || 'var(--text-secondary)',
      border: color ? `1px solid ${color}44` : '1px solid var(--border)',
      padding: '2px 6px', borderRadius: 4,
    }}>{children}</span>
  );
}

export default function ActorDetail() {
  const { id } = useParams();
  const { data, loading, error } = useApi(`/api/actors/${id}/detail`);

  if (loading) return <div className="page"><div className="loading"><div className="spinner" /> Loading…</div></div>;
  if (error)   return <div className="page"><div className="error-box">⚠ {error}</div></div>;
  if (!data)   return null;

  const { actor, techniques, tacticCount, relatedVulns, sigmaRuleCount, intelMentions } = data;
  const sortedTactics = Object.entries(tacticCount || {}).sort((a, b) => b[1] - a[1]);

  return (
    <div className="page">
      <div style={{ marginBottom: 4 }}>
        <Link to="/actors" style={{ fontSize: 12, color: 'var(--accent-blue)' }}>← All threat actors</Link>
      </div>
      <div className="page-title">{actor.name}</div>
      <div className="page-subtitle">
        {[actor.origin, actor.motivation].filter(Boolean).join(' · ') || 'attribution unknown'}
      </div>

      {/* KPI strip */}
      <div className="kpi-grid kpi-grid-6" style={{ marginBottom: 16 }}>
        <div className="kpi-card">
          <div className="kpi-label">Aliases</div>
          <div className="kpi-value">{(actor.aliases || []).length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">TTPs (ATT&CK)</div>
          <div className="kpi-value">{techniques.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Sigma rules<br />covering TTPs</div>
          <div className="kpi-value" style={{ color: sigmaRuleCount ? 'var(--accent-teal)' : 'var(--text-muted)' }}>
            {sigmaRuleCount}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Related KEV/HIGH CVEs</div>
          <div className="kpi-value">{relatedVulns.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Intel mentions</div>
          <div className="kpi-value">{intelMentions.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Last seen</div>
          <div className="kpi-value" style={{ fontSize: 14 }}>{fmtDate(actor.last_seen)}</div>
          <div className="kpi-sub">first seen {fmtDate(actor.first_seen)}</div>
        </div>
      </div>

      <Annotations kind="actor" id={String(actor.id)} />

      {actor.description && (
        <Section title="Description">
          <div style={{ fontSize: 13, lineHeight: 1.6 }}>{actor.description}</div>
        </Section>
      )}

      {(actor.aliases || []).length > 0 && (
        <Section title="Known aliases">
          <div>{(actor.aliases || []).map(a => <Pill key={a}>{a}</Pill>)}</div>
        </Section>
      )}

      {sortedTactics.length > 0 && (
        <Section title="MITRE ATT&CK tactic coverage" count={`${sortedTactics.length} tactics · ${techniques.length} techniques`}>
          <div style={{ padding: '4px 0' }}>
            {sortedTactics.map(([tac, n]) => {
              const max = sortedTactics[0][1];
              const pct = Math.round((n / max) * 100);
              return (
                <div key={tac} style={{ marginBottom: 6 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 2 }}>
                    <span>{tac}</span><span className="muted">{n}</span>
                  </div>
                  <div style={{ height: 5, background: 'var(--border)', borderRadius: 2, overflow: 'hidden' }}>
                    <div style={{ width: `${pct}%`, height: '100%', background: 'var(--accent-teal)' }} />
                  </div>
                </div>
              );
            })}
          </div>
        </Section>
      )}

      {techniques.length > 0 && (
        <Section title="Techniques" count={techniques.length}>
          <div>{techniques.map(t => (
            <Pill key={t.technique_id}>
              <strong>{t.technique_id}</strong> — {t.name}
            </Pill>
          ))}</div>
        </Section>
      )}

      {relatedVulns.length > 0 && (
        <Section title="🔗 Related vulnerabilities (via shared TTPs)" count={relatedVulns.length}>
          <div className="table-wrap">
            <table>
              <thead><tr><th>CVE</th><th>Sev</th><th>CVSS</th><th>EPSS</th><th>Exploit</th><th>Vendor / Product</th></tr></thead>
              <tbody>
                {relatedVulns.map(v => (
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
                    <td style={{ fontSize: 10 }}>
                      {v.has_metasploit_module && <span style={{ color: 'var(--severity-critical)' }}>MSF </span>}
                      {v.has_public_poc && !v.has_metasploit_module && <span style={{ color: 'var(--severity-medium)' }}>PoC</span>}
                      {!v.has_public_poc && <span style={{ color: 'var(--text-muted)' }}>—</span>}
                    </td>
                    <td className="muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                      {[v.vendor, v.product].filter(Boolean).join(' / ') || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {intelMentions.length > 0 && (
        <Section title="📰 Recent intel mentions" count={intelMentions.length}>
          <div style={{ fontSize: 12, lineHeight: 1.7 }}>
            {intelMentions.map(it => (
              <div key={it.id} style={{ marginBottom: 4 }}>
                <span className="muted" style={{ marginRight: 8 }}>{fmtDate(it.occurred_at)}</span>
                <Pill>{it.source}</Pill>
                {it.title}
              </div>
            ))}
          </div>
        </Section>
      )}
    </div>
  );
}
