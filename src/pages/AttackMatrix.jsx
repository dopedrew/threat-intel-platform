import React, { useState } from 'react';
import { useApi } from '../hooks/useApi';

/* ── heat colour scale ─────────────────────────────────────────────────────── */
function heatColor(count, max) {
  if (!count || !max) return { bg: 'rgba(255,255,255,0.04)', text: '#94a3b8' };
  const ratio = Math.min(count / Math.max(max, 1), 1);
  if (ratio < 0.1)  return { bg: 'rgba(59,130,246,0.20)',  text: '#93c5fd' }; // blue
  if (ratio < 0.25) return { bg: 'rgba(99,102,241,0.30)',  text: '#a5b4fc' }; // indigo
  if (ratio < 0.50) return { bg: 'rgba(168,85,247,0.35)',  text: '#d8b4fe' }; // purple
  if (ratio < 0.75) return { bg: 'rgba(245,158,11,0.35)',  text: '#fcd34d' }; // amber
  return               { bg: 'rgba(239,68,68,0.40)',        text: '#fca5a5' }; // red
}

/* sigma coverage tier — green = covered, amber = partial, red = blind */
function coverageColor(tier) {
  switch (tier) {
    case 'strong':  return { bg: 'rgba(34,197,94,0.30)',  text: '#86efac' };
    case 'partial': return { bg: 'rgba(245,158,11,0.28)', text: '#fcd34d' };
    case 'none':    return { bg: 'rgba(239,68,68,0.30)',  text: '#fca5a5' };
    default:        return { bg: 'rgba(255,255,255,0.04)', text: '#94a3b8' };
  }
}

/* detection-gap — bright when actors high AND rules zero/scarce */
function gapColor(gap, max) {
  if (!gap || !max) return { bg: 'rgba(255,255,255,0.04)', text: '#94a3b8' };
  const ratio = Math.min(gap / max, 1);
  if (ratio < 0.15) return { bg: 'rgba(34,197,94,0.18)',  text: '#86efac' };
  if (ratio < 0.40) return { bg: 'rgba(99,102,241,0.25)', text: '#a5b4fc' };
  if (ratio < 0.70) return { bg: 'rgba(245,158,11,0.35)', text: '#fcd34d' };
  return                  { bg: 'rgba(239,68,68,0.50)',   text: '#fecaca' };
}

function cellColor(tech, mode, ctx) {
  if (mode === 'coverage') return coverageColor(tech.coverage_tier);
  if (mode === 'gap')      return gapColor(tech.gap_score, ctx.maxGap);
  return heatColor(tech.actor_count, ctx.maxActorCount);
}

/* ── severity badge ─────────────────────────────────────────────────────────── */
function SevBadge({ sev }) {
  const colors = {
    CRITICAL: { bg: 'rgba(239,68,68,0.2)',   text: '#fca5a5', border: 'rgba(239,68,68,0.4)' },
    HIGH:     { bg: 'rgba(245,158,11,0.2)',  text: '#fcd34d', border: 'rgba(245,158,11,0.4)' },
    MEDIUM:   { bg: 'rgba(99,102,241,0.2)',  text: '#a5b4fc', border: 'rgba(99,102,241,0.4)' },
    LOW:      { bg: 'rgba(100,116,139,0.2)', text: '#94a3b8', border: 'rgba(100,116,139,0.4)' },
  };
  const c = colors[sev] || colors.LOW;
  return <span style={{ fontSize: '10px', fontWeight: 800, padding: '2px 7px', borderRadius: '4px', background: c.bg, color: c.text, border: `1px solid ${c.border}` }}>{sev}</span>;
}

/* ── technique detail panel ────────────────────────────────────────────────── */
function TechniqueDetail({ tech, onClose }) {
  const { data, loading } = useApi(tech ? `/api/mitre/technique/${tech.technique_id}` : null);
  const detail = data?.technique || {};
  const actors = data?.actors || [];
  const vulns  = data?.relatedVulns || [];

  return (
    <div style={{
      position: 'fixed', inset: 0, zIndex: 50, display: 'flex',
      alignItems: 'center', justifyContent: 'center',
      background: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(8px)',
    }} onClick={onClose}>
      <div style={{
        background: '#0c1526', border: '1px solid rgba(255,255,255,0.12)',
        borderRadius: '16px', width: '680px', maxWidth: '95vw',
        maxHeight: '85vh', display: 'flex', flexDirection: 'column',
        boxShadow: '0 30px 60px rgba(0,0,0,0.7)',
      }} onClick={e => e.stopPropagation()}>

        {/* Header */}
        <div style={{ padding: '24px 28px 18px', borderBottom: '1px solid rgba(255,255,255,0.08)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <div style={{ fontSize: '11px', color: '#475569', fontWeight: 700, letterSpacing: '.12em', textTransform: 'uppercase', marginBottom: '6px' }}>
                {tech.technique_id}
              </div>
              <div style={{ fontSize: '22px', fontWeight: 800, color: '#f1f5f9', lineHeight: 1.2 }}>{tech.name}</div>
            </div>
            <button onClick={onClose} style={{ background: 'none', border: 'none', color: '#475569', fontSize: '22px', cursor: 'pointer', lineHeight: 1, padding: '0 0 0 20px', flexShrink: 0 }}>✕</button>
          </div>

          <div style={{ display: 'flex', gap: '8px', marginTop: '12px', flexWrap: 'wrap' }}>
            {(detail.tactic || tech.tactic || []).map(t => (
              <span key={t} style={{ fontSize: '11px', fontWeight: 700, padding: '3px 10px', borderRadius: '999px', background: 'rgba(99,102,241,0.18)', color: '#a5b4fc', border: '1px solid rgba(99,102,241,0.3)' }}>{t}</span>
            ))}
            <span style={{ fontSize: '11px', fontWeight: 700, padding: '3px 10px', borderRadius: '999px', background: actors.length ? 'rgba(239,68,68,0.15)' : 'rgba(100,116,139,0.15)', color: actors.length ? '#fca5a5' : '#64748b', border: `1px solid ${actors.length ? 'rgba(239,68,68,0.3)' : 'rgba(100,116,139,0.3)'}` }}>
              {loading ? '…' : `${actors.length} actor${actors.length !== 1 ? 's' : ''}`}
            </span>
            {tech.url && (
              <a href={tech.url} target="_blank" rel="noreferrer" style={{ fontSize: '11px', fontWeight: 700, padding: '3px 10px', borderRadius: '999px', background: 'rgba(34,197,94,0.12)', color: '#86efac', border: '1px solid rgba(34,197,94,0.25)', textDecoration: 'none' }}>↗ MITRE</a>
            )}
          </div>
        </div>

        {/* Scrollable body */}
        <div style={{ overflowY: 'auto', padding: '20px 28px 24px', flex: 1 }}>
          {loading ? (
            <div style={{ color: '#475569', fontSize: '14px' }}>Loading details…</div>
          ) : (
            <>
              {/* Description */}
              {detail.description && (
                <div style={{ marginBottom: '24px' }}>
                  <div style={{ fontSize: '11px', fontWeight: 800, color: '#475569', letterSpacing: '.1em', textTransform: 'uppercase', marginBottom: '8px' }}>Description</div>
                  <div style={{ fontSize: '13px', color: '#94a3b8', lineHeight: 1.6, background: 'rgba(255,255,255,0.03)', borderRadius: '8px', padding: '12px 14px', border: '1px solid rgba(255,255,255,0.06)' }}>
                    {detail.description}
                  </div>
                </div>
              )}

              {/* Threat Actors */}
              <div style={{ marginBottom: '24px' }}>
                <div style={{ fontSize: '11px', fontWeight: 800, color: '#475569', letterSpacing: '.1em', textTransform: 'uppercase', marginBottom: '10px' }}>
                  Threat Actors Using This Technique ({actors.length})
                </div>
                {actors.length === 0 ? (
                  <div style={{ fontSize: '13px', color: '#334155' }}>No mapped actors in database.</div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {actors.map(a => (
                      <div key={a.stix_id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 14px', background: 'rgba(255,255,255,0.04)', borderRadius: '8px', border: '1px solid rgba(255,255,255,0.06)' }}>
                        <div>
                          <span style={{ fontSize: '13px', fontWeight: 700, color: '#e2e8f0' }}>{a.name}</span>
                          {a.aliases && a.aliases.length > 0 && (
                            <span style={{ fontSize: '11px', color: '#475569', marginLeft: '8px' }}>aka {a.aliases.slice(0,2).join(', ')}</span>
                          )}
                        </div>
                        <div style={{ display: 'flex', gap: '6px', alignItems: 'center', flexShrink: 0, marginLeft: '12px' }}>
                          {a.origin && <span style={{ fontSize: '10px', fontWeight: 700, padding: '2px 7px', borderRadius: '4px', background: 'rgba(245,158,11,0.15)', color: '#fcd34d', border: '1px solid rgba(245,158,11,0.25)' }}>{a.origin}</span>}
                          {a.motivation && <span style={{ fontSize: '10px', color: '#475569' }}>{a.motivation}</span>}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Related KEV CVEs */}
              {vulns.length > 0 && (
                <div>
                  <div style={{ fontSize: '11px', fontWeight: 800, color: '#475569', letterSpacing: '.1em', textTransform: 'uppercase', marginBottom: '10px' }}>
                    Related KEV / Exploited CVEs
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    {vulns.slice(0, 6).map(v => (
                      <div key={v.cve_id} style={{ display: 'flex', alignItems: 'center', gap: '10px', padding: '8px 12px', background: 'rgba(255,255,255,0.03)', borderRadius: '7px', border: '1px solid rgba(255,255,255,0.05)' }}>
                        <SevBadge sev={v.severity} />
                        <span style={{ fontSize: '12px', fontWeight: 700, color: '#60a5fa', minWidth: '110px' }}>{v.cve_id}</span>
                        <span style={{ fontSize: '12px', color: '#64748b', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {v.vendor} {v.product} — {v.description?.slice(0, 60)}
                        </span>
                        {v.cvss_score && <span style={{ fontSize: '11px', fontWeight: 700, color: '#94a3b8', flexShrink: 0 }}>{v.cvss_score}</span>}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

/* ── main component ─────────────────────────────────────────────────────────── */
export default function AttackMatrix() {
  const { data, loading, error } = useApi('/api/mitre/coverage');
  const [selected, setSelected] = useState(null);
  const [filter, setFilter] = useState('');
  const [minActors, setMinActors] = useState(0);
  const [mode, setMode] = useState('actors'); // actors | coverage | gap

  if (loading) return <div className="page-loading">Loading ATT&CK Matrix…</div>;
  if (error)   return <div className="page-error">Failed to load matrix: {error}</div>;
  if (!data)   return null;

  const { tactics, techniques, maxActorCount, maxGap, total } = data;
  const filterLow = filter.toLowerCase();

  function matchFilter(tech) {
    if (tech.actor_count < minActors) return false;
    if (!filterLow) return true;
    return tech.name.toLowerCase().includes(filterLow) ||
           tech.technique_id.toLowerCase().includes(filterLow);
  }

  return (
    <div style={{ padding: '24px' }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '20px', flexWrap: 'wrap', gap: '12px' }}>
        <div>
          <h1 style={{ margin: 0, fontSize: '22px', fontWeight: 800, color: 'var(--text-primary)' }}>⚔️ MITRE ATT&CK Matrix</h1>
          <div style={{ fontSize: '13px', color: '#64748b', marginTop: '4px' }}>
            {total} techniques across {tactics.length} tactics —{' '}
            {mode === 'actors'   && 'heat = actor coverage'}
            {mode === 'coverage' && 'heat = Sigma rule coverage (green=covered, red=blind)'}
            {mode === 'gap'      && 'heat = detection gap (bright = high actor use, no Sigma rules)'}
          </div>
        </div>
        <div style={{ display: 'flex', gap: '10px', alignItems: 'center', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', borderRadius: 8, overflow: 'hidden', border: '1px solid var(--border)' }}>
            {[
              ['actors',   'Actor heat'],
              ['coverage', 'Sigma coverage'],
              ['gap',      'Detection gap'],
            ].map(([k, label]) => (
              <button key={k}
                onClick={() => setMode(k)}
                style={{
                  background: mode === k ? 'rgba(0,166,62,0.14)' : 'var(--bg-card)',
                  color: mode === k ? 'var(--accent-green-text)' : 'var(--text-secondary)',
                  border: 'none',
                  padding: '7px 12px', fontSize: 12, fontWeight: 600,
                  cursor: 'pointer', borderRight: '1px solid var(--border)',
                }}
              >{label}</button>
            ))}
          </div>
          <input
            value={filter}
            onChange={e => setFilter(e.target.value)}
            placeholder="Filter techniques…"
            style={{
              background: 'var(--bg-secondary)', border: '1px solid var(--border)',
              borderRadius: '8px', padding: '7px 12px', color: 'var(--text-primary)', fontSize: '13px', width: '200px',
            }}
          />
          <select
            value={minActors}
            onChange={e => setMinActors(Number(e.target.value))}
            style={{ background: 'var(--bg-secondary)', border: '1px solid var(--border)', borderRadius: '8px', padding: '7px 10px', color: 'var(--text-primary)', fontSize: '13px' }}
          >
            <option value={0}>All techniques</option>
            <option value={1}>Used by ≥1 actor</option>
            <option value={3}>Used by ≥3 actors</option>
            <option value={5}>Used by ≥5 actors</option>
            <option value={10}>Used by ≥10 actors</option>
          </select>
        </div>
      </div>

      {/* Heat legend — swaps based on view mode */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '16px', flexWrap: 'wrap', alignItems: 'center' }}>
        <span style={{ fontSize: '11px', color: '#64748b', fontWeight: 700, marginRight: '4px' }}>HEAT:</span>
        {mode === 'actors' && [
          { label: '0 actors', ...heatColor(0, 10) },
          { label: '1–2',      ...heatColor(1, 10) },
          { label: '3–5',      ...heatColor(3, 10) },
          { label: '6–10',     ...heatColor(6, 10) },
          { label: '11+',      ...heatColor(10, 10) },
        ].map(({ label, bg, text }) => (
          <span key={label} style={{ fontSize: '11px', fontWeight: 600, padding: '3px 10px', borderRadius: '6px', background: bg, color: text }}>{label}</span>
        ))}
        {mode === 'coverage' && [
          { label: 'No Sigma rules', ...coverageColor('none') },
          { label: 'Partial (1–2)',  ...coverageColor('partial') },
          { label: 'Strong (3+)',    ...coverageColor('strong') },
        ].map(({ label, bg, text }) => (
          <span key={label} style={{ fontSize: '11px', fontWeight: 600, padding: '3px 10px', borderRadius: '6px', background: bg, color: text }}>{label}</span>
        ))}
        {mode === 'gap' && [
          { label: 'Low gap',     ...gapColor(0.05, 1) },
          { label: 'Medium',      ...gapColor(0.3,  1) },
          { label: 'High',        ...gapColor(0.55, 1) },
          { label: 'Critical',    ...gapColor(0.95, 1) },
        ].map(({ label, bg, text }) => (
          <span key={label} style={{ fontSize: '11px', fontWeight: 600, padding: '3px 10px', borderRadius: '6px', background: bg, color: text }}>{label}</span>
        ))}
      </div>

      {/* Matrix grid */}
      <div style={{
        overflowX: 'auto',
        overflowY: 'auto',
        maxHeight: 'calc(100vh - 220px)',
        borderRadius: '12px',
        border: '1px solid rgba(255,255,255,0.08)',
      }}>
        <table style={{ borderCollapse: 'collapse', width: '100%', minWidth: `${tactics.length * 130}px` }}>
          <thead>
            <tr>
              {tactics.map(tactic => {
                const count = (techniques[tactic] || []).filter(matchFilter).length;
                return (
                  <th key={tactic} style={{
                    padding: '10px 8px', background: 'var(--bg-secondary)',
                    fontSize: '11px', fontWeight: 800, letterSpacing: '.05em', textTransform: 'uppercase',
                    color: 'var(--text-secondary)', textAlign: 'center', position: 'sticky', top: 0, zIndex: 2,
                    borderRight: '1px solid var(--border)',
                    borderBottom: '2px solid var(--accent-green)',
                    whiteSpace: 'nowrap',
                  }}>
                    {tactic}
                    <div style={{ fontSize: '10px', fontWeight: 600, color: '#475569', marginTop: '2px' }}>{count}</div>
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            <tr style={{ verticalAlign: 'top' }}>
              {tactics.map(tactic => {
                const techs = (techniques[tactic] || []).filter(matchFilter);
                return (
                  <td key={tactic} style={{
                    padding: '6px', verticalAlign: 'top',
                    borderRight: '1px solid var(--border)',
                    background: 'var(--bg-card)',
                    minWidth: '130px',
                  }}>
                    {techs.map(tech => {
                      const { bg, text } = cellColor(tech, mode, { maxActorCount, maxGap });
                      const isSelected = selected?.technique_id === tech.technique_id;
                      const tipParts = [
                        `${tech.technique_id} — ${tech.actor_count} actors`,
                        `${tech.sigma_count ?? 0} Sigma rules${tech.sigma_high ? ` (${tech.sigma_high} high/critical)` : ''}`,
                      ];
                      return (
                        <div
                          key={tech.technique_id}
                          onClick={() => setSelected(tech)}
                          style={{
                            padding: '5px 7px', marginBottom: '3px', borderRadius: '5px',
                            background: isSelected ? 'rgba(99,102,241,0.4)' : bg,
                            color: text, fontSize: '11px', lineHeight: 1.3,
                            cursor: 'pointer', transition: 'all .12s',
                            border: isSelected ? '1px solid rgba(99,102,241,0.7)' : '1px solid transparent',
                          }}
                          onMouseEnter={e => { e.currentTarget.style.borderColor = 'rgba(255,255,255,0.2)'; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                          onMouseLeave={e => { e.currentTarget.style.borderColor = isSelected ? 'rgba(99,102,241,0.7)' : 'transparent'; e.currentTarget.style.transform = ''; }}
                          title={tipParts.join(' · ')}
                        >
                          <div style={{ fontWeight: 700, fontSize: '10px', color: '#475569', marginBottom: '1px' }}>{tech.technique_id}</div>
                          <div>{tech.name}</div>
                          <div style={{ display: 'flex', gap: 6, fontSize: '10px', marginTop: '2px', opacity: 0.75 }}>
                            {tech.actor_count > 0 && <span>↑ {tech.actor_count}</span>}
                            {tech.sigma_count > 0
                              ? <span title="Sigma rules">⚙ {tech.sigma_count}</span>
                              : tech.actor_count > 0 && <span style={{ color: '#fca5a5' }} title="No Sigma rules">⚙ 0</span>}
                          </div>
                        </div>
                      );
                    })}
                    {techs.length === 0 && (
                      <div style={{ fontSize: '11px', color: '#1e293b', padding: '4px' }}>—</div>
                    )}
                  </td>
                );
              })}
            </tr>
          </tbody>
        </table>
      </div>

      {selected && <TechniqueDetail tech={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
