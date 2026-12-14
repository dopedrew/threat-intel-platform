import { useEffect, useState } from 'react';

const SEV_COLOR = { Critical: '#ef4444', High: '#f97316', Medium: '#eab308', Low: '#22c55e' };

function KevBadge({ severity }) {
  const c = SEV_COLOR[severity] || '#64748b';
  return (
    <span style={{
      fontSize: 10, fontWeight: 700, padding: '1px 6px', borderRadius: 4,
      background: c + '22', color: c, border: `1px solid ${c}55`, whiteSpace: 'nowrap'
    }}>{severity || '—'}</span>
  );
}

function TechPill({ tech }) {
  return (
    <span style={{
      fontSize: 11, padding: '2px 7px', borderRadius: 4, marginRight: 4, marginBottom: 4,
      display: 'inline-block',
      background: 'rgba(239,68,68,.12)', color: '#fca5a5',
      border: '1px solid rgba(239,68,68,.25)',
    }} title={`${tech.tactic} — ${tech.name}`}>
      {tech.id}
    </span>
  );
}

export default function ActorKev() {
  const [data, setData]     = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState(null);
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    fetch('/api/cti/actor-kev')
      .then(r => r.json())
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, []);

  if (loading) return <div className="p20 muted">Loading actor → KEV cross-reference…</div>;
  if (error)   return <div className="p20" style={{ color: '#f87171' }}>Error: {error}</div>;

  const actors = (data?.actors || []).filter(a =>
    !search || a.name.toLowerCase().includes(search.toLowerCase()) || (a.origin||'').toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div style={{ padding: '20px 24px', maxWidth: 1400, margin: '0 auto' }}>
      {/* Header */}
      <div style={{ marginBottom: 20 }}>
        <h2 style={{ margin: '0 0 4px', fontSize: 22, fontWeight: 800 }}>
          🔗 Actor → KEV Cross-Reference
        </h2>
        <p style={{ margin: 0, color: '#64748b', fontSize: 13 }}>
          Threat actors with exploitation techniques mapped against CISA KEV catalog
        </p>
      </div>

      {/* KPI strip */}
      <div style={{ display: 'flex', gap: 16, marginBottom: 20, flexWrap: 'wrap' }}>
        {[
          { label: 'Actors w/ Exploit Techs', value: data?.total_actors || 0, color: '#f87171' },
          { label: 'KEV CVEs (recent)', value: data?.total_kevs || 0, color: '#fbbf24' },
          { label: 'Exploit Technique Types', value: 9, color: '#60a5fa' },
        ].map(k => (
          <div key={k.label} style={{
            padding: '12px 20px', borderRadius: 10, minWidth: 140, textAlign: 'center',
            background: 'rgba(255,255,255,.04)', border: '1px solid rgba(255,255,255,.08)',
          }}>
            <div style={{ fontSize: 26, fontWeight: 800, color: k.color }}>{k.value}</div>
            <div style={{ fontSize: 11, color: '#64748b', marginTop: 2, textTransform: 'uppercase', letterSpacing: '.06em' }}>{k.label}</div>
          </div>
        ))}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 340px', gap: 20, alignItems: 'start' }}>
        {/* Actor table */}
        <div style={{ background: 'rgba(255,255,255,.03)', border: '1px solid rgba(255,255,255,.08)', borderRadius: 12, overflow: 'hidden' }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid rgba(255,255,255,.08)', display: 'flex', gap: 10, alignItems: 'center' }}>
            <input
              value={search} onChange={e => setSearch(e.target.value)}
              placeholder="Search actors or origin…"
              style={{
                flex: 1, background: 'rgba(0,0,0,.3)', border: '1px solid rgba(255,255,255,.1)',
                borderRadius: 7, padding: '6px 12px', color: '#e2e8f0', fontSize: 13, outline: 'none',
              }}
            />
            <span style={{ color: '#64748b', fontSize: 12, whiteSpace: 'nowrap' }}>{actors.length} actors</span>
          </div>
          <div style={{ maxHeight: 'calc(100vh - 320px)', overflowY: 'auto' }}>
            <table className="table-cards" style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ background: 'rgba(255,255,255,.04)', position: 'sticky', top: 0, zIndex: 1 }}>
                  <th style={{ padding: '8px 14px', textAlign: 'left', color: '#475569', fontWeight: 700, letterSpacing: '.06em' }}>Actor</th>
                  <th style={{ padding: '8px 14px', textAlign: 'left', color: '#475569', fontWeight: 700 }}>Origin</th>
                  <th style={{ padding: '8px 10px', textAlign: 'center', color: '#475569', fontWeight: 700 }}>Exploit Techs</th>
                  <th style={{ padding: '8px 10px', textAlign: 'center', color: '#475569', fontWeight: 700 }}>Total Techs</th>
                  <th style={{ padding: '8px 14px', textAlign: 'left', color: '#475569', fontWeight: 700 }}>Techniques</th>
                </tr>
              </thead>
              <tbody>
                {actors.map(a => (
                  <tr
                    key={a.id}
                    onClick={() => setSelected(selected?.id === a.id ? null : a)}
                    style={{
                      borderTop: '1px solid rgba(255,255,255,.04)',
                      cursor: 'pointer',
                      background: selected?.id === a.id ? 'rgba(99,102,241,.12)' : 'transparent',
                      transition: 'background .1s',
                    }}
                    onMouseEnter={e => { if (selected?.id !== a.id) e.currentTarget.style.background = 'rgba(255,255,255,.03)'; }}
                    onMouseLeave={e => { if (selected?.id !== a.id) e.currentTarget.style.background = 'transparent'; }}
                  >
                    <td data-label="Actor" style={{ padding: '8px 14px', fontWeight: 700, color: '#e2e8f0', whiteSpace: 'nowrap' }}>{a.name}</td>
                    <td data-label="Origin" style={{ padding: '8px 14px', color: '#94a3b8', whiteSpace: 'nowrap' }}>{a.origin || '—'}</td>
                    <td data-label="Exploit Techs" style={{ padding: '8px 10px', textAlign: 'center' }}>
                      <span style={{ color: '#f87171', fontWeight: 800, fontSize: 13 }}>{a.exploit_tech_count}</span>
                    </td>
                    <td data-label="Total Techs" style={{ padding: '8px 10px', textAlign: 'center', color: '#64748b' }}>{a.total_tech_count}</td>
                    <td data-label="Techniques" style={{ padding: '8px 14px' }}>
                      {(a.exploit_techs || []).slice(0, 4).map(t => <TechPill key={t.id} tech={t} />)}
                      {a.exploit_techs?.length > 4 && <span style={{ color: '#64748b', fontSize: 11 }}>+{a.exploit_techs.length - 4}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right panel: KEV feed + selected actor detail */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {selected && (
            <div style={{ background: 'rgba(99,102,241,.08)', border: '1px solid rgba(99,102,241,.25)', borderRadius: 12, padding: '14px 16px' }}>
              <div style={{ fontWeight: 800, fontSize: 14, marginBottom: 6, color: '#a5b4fc' }}>{selected.name}</div>
              <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 8 }}>
                {selected.origin && <span>🌍 {selected.origin} · </span>}
                {selected.motivation && <span>🎯 {selected.motivation}</span>}
              </div>
              <div style={{ fontSize: 11, fontWeight: 700, color: '#64748b', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 6 }}>
                Exploitation Techniques ({selected.exploit_tech_count})
              </div>
              <div>
                {(selected.exploit_techs || []).map(t => (
                  <div key={t.id} style={{ marginBottom: 4, display: 'flex', gap: 8, alignItems: 'baseline' }}>
                    <TechPill tech={t} />
                    <span style={{ fontSize: 11, color: '#94a3b8' }}>{t.name}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Recent KEV CVEs */}
          <div style={{ background: 'rgba(255,255,255,.03)', border: '1px solid rgba(255,255,255,.08)', borderRadius: 12, overflow: 'hidden' }}>
            <div style={{ padding: '10px 14px', borderBottom: '1px solid rgba(255,255,255,.08)', fontSize: 11, fontWeight: 700, color: '#475569', textTransform: 'uppercase', letterSpacing: '.06em' }}>
              Recent KEV CVEs
            </div>
            <div style={{ maxHeight: selected ? 260 : 480, overflowY: 'auto' }}>
              {(data?.kevs || []).map(k => (
                <div key={k.cve_id} style={{ padding: '8px 14px', borderBottom: '1px solid rgba(255,255,255,.04)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 2 }}>
                    <span style={{ fontSize: 12, fontWeight: 700, color: '#e2e8f0', fontFamily: 'monospace' }}>{k.cve_id}</span>
                    <KevBadge severity={k.severity} />
                  </div>
                  <div style={{ fontSize: 11, color: '#64748b', marginBottom: 1 }}>{k.vendor} — {k.product}</div>
                  {k.added_to_kev && (
                    <div style={{ fontSize: 10, color: '#475569' }}>
                      Added: {new Date(k.added_to_kev).toLocaleDateString()}
                      {k.cvss_score && <span> · CVSS {k.cvss_score}</span>}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
