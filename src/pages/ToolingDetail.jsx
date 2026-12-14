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

export default function ToolingDetail() {
  const { id } = useParams();
  const { data, loading, error } = useApi(`/api/tooling/${id}/detail`);

  if (loading) return <div className="page"><div className="loading"><div className="spinner" /> Loading…</div></div>;
  if (error)   return <div className="page"><div className="error-box">⚠ {error}</div></div>;
  if (!data)   return null;

  const { tool, techniques, tacticCount, actors, relatedVulns, sigmaRuleCount, intelMentions } = data;
  const sortedTactics = Object.entries(tacticCount || {}).sort((a, b) => b[1] - a[1]);
  const attributed = actors.filter(a => a.confidence === 'attributed');
  const comentioned = actors.filter(a => a.confidence !== 'attributed');

  return (
    <div className="page">
      <div style={{ marginBottom: 4 }}>
        <Link to="/tooling" style={{ fontSize: 12, color: 'var(--accent-blue)' }}>← All tooling</Link>
      </div>
      <div className="page-title">
        {tool.name}
        {tool.attack_id && (
          <span style={{ fontSize: 13, fontFamily: 'monospace', color: 'var(--text-muted)', marginLeft: 10 }}>
            {tool.attack_id}
          </span>
        )}
      </div>
      <div className="page-subtitle">
        {[tool.kind, tool.source === 'watchlist' ? 'not catalogued by MITRE' : 'MITRE ATT&CK']
          .filter(Boolean).join(' · ')}
        {(tool.platforms || []).length > 0 && ` · ${tool.platforms.join(', ')}`}
      </div>

      <div className="kpi-grid kpi-grid-6" style={{ marginBottom: 16 }}>
        <div className="kpi-card">
          <div className="kpi-label">Actors (attributed)</div>
          <div className="kpi-value">{attributed.length}</div>
          <div className="kpi-sub">{comentioned.length} co-mentioned</div>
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
          <div className="kpi-value">{tool.feed_count || intelMentions.length}</div>
          <div className="kpi-sub">{intelMentions.length} shown</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Last seen</div>
          <div className="kpi-value" style={{ fontSize: 14 }}>{fmtDate(tool.last_seen)}</div>
          <div className="kpi-sub">first seen {fmtDate(tool.first_seen)}</div>
        </div>
      </div>

      <Annotations kind="tooling" id={String(tool.id)} />

      {tool.description && (
        <Section title="Description">
          <div style={{ fontSize: 13, lineHeight: 1.6 }}>{tool.description}</div>
          {tool.reference_url && (
            <div style={{ marginTop: 10, fontSize: 12 }}>
              <a href={tool.reference_url} target="_blank" rel="noreferrer"
                 style={{ color: 'var(--accent-blue)' }}>Reference ↗</a>
            </div>
          )}
        </Section>
      )}

      {(tool.aliases || []).length > 0 && (
        <Section title="Known aliases">
          <div>{(tool.aliases || []).map(a => <Pill key={a}>{a}</Pill>)}</div>
        </Section>
      )}

      {attributed.length > 0 && (
        <Section title="Actors using this tool" count={`${attributed.length} attributed by MITRE`}>
          <div>{attributed.map(a => (
            a.actor_id
              ? <Link key={a.actor_name + a.evidence_type} to={`/actors/${a.actor_id}`}
                      style={{ textDecoration: 'none' }}><Pill color="var(--accent-blue)">{a.actor_name}</Pill></Link>
              : <Pill key={a.actor_name + a.evidence_type}>{a.actor_name}</Pill>
          ))}</div>
        </Section>
      )}

      {comentioned.length > 0 && (
        <Section title="Co-mentioned in intel" count={`${comentioned.length} names`}>
          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 10, lineHeight: 1.6 }}>
            These names appeared in the same feed items as {tool.name}. That is a lead
            to follow, not attribution: nothing here is a sourced claim that the actor
            used the tool.
          </div>
          <div>{comentioned.map(a => (
            a.actor_id
              ? <Link key={a.actor_name} to={`/actors/${a.actor_id}`} style={{ textDecoration: 'none' }}>
                  <Pill color="var(--accent-blue)">{a.actor_name}</Pill>
                </Link>
              : <Pill key={a.actor_name}>{a.actor_name}</Pill>
          ))}</div>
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
            <Pill key={t.technique_id}><strong>{t.technique_id}</strong> — {t.name}</Pill>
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
        <Section title="📰 Intel mentions" count={`${intelMentions.length} of ${tool.feed_count || intelMentions.length}`}>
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

      {!techniques.length && !actors.length && !intelMentions.length && (
        <Section title="No linked intelligence yet">
          <div style={{ fontSize: 13, lineHeight: 1.6, color: 'var(--text-secondary)' }}>
            Nothing is linked to {tool.name} yet. For a watchlist entry that usually
            means the feed has not named it since it was added; for an ATT&CK entry it
            means MITRE records no actors or techniques for it.
          </div>
        </Section>
      )}
    </div>
  );
}
