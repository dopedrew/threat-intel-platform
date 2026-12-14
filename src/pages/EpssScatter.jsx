import React, { useMemo, useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useApi } from '../hooks/useApi';

const W = 880, H = 540;
const PAD = { l: 60, r: 24, t: 28, b: 48 };
const PLOT_W = W - PAD.l - PAD.r;
const PLOT_H = H - PAD.t - PAD.b;

// EPSS spans 5+ orders of magnitude. Log10 with a floor at 1e-4.
const EPSS_FLOOR = 1e-4;
const yLog = (e) => Math.log10(Math.max(Number(e) || EPSS_FLOOR, EPSS_FLOOR));
const Y_MIN = yLog(EPSS_FLOOR), Y_MAX = yLog(1);
const yScale = (e) => PAD.t + PLOT_H - ((yLog(e) - Y_MIN) / (Y_MAX - Y_MIN)) * PLOT_H;
const xScale = (c) => PAD.l + (Math.max(0, Math.min(10, Number(c) || 0)) / 10) * PLOT_W;

function colorFor(p) {
  if (p.kev)     return '#ef4444';
  if (p.has_msf) return '#f97316';
  if (p.has_poc) return '#f59e0b';
  return '#3b82f6';
}

function radiusFor(p) {
  const a = Number(p.asset_count) || 0;
  if (a <= 0) return 2.8;
  return Math.min(14, 3.5 + Math.sqrt(a) * 2.2);
}

export default function EpssScatter() {
  const { data, loading, error } = useApi('/api/vulns/scatter?limit=2500');
  const [hover, setHover] = useState(null);
  const [filter, setFilter] = useState('all'); // all | kev | poc | exposed
  const navigate = useNavigate();
  const svgRef = useRef(null);

  const points = useMemo(() => {
    const all = data?.points || [];
    return all.filter(p => {
      if (filter === 'kev')     return p.kev;
      if (filter === 'poc')     return p.has_poc;
      if (filter === 'exposed') return p.asset_count > 0;
      return true;
    });
  }, [data, filter]);

  // Sort low-priority first so KEV/exposed dots render on top.
  const ordered = useMemo(
    () => [...points].sort((a, b) =>
      (Number(a.kev) - Number(b.kev)) ||
      (Math.sign(a.asset_count - b.asset_count)) ||
      (Number(a.has_msf) - Number(b.has_msf))
    ),
    [points]
  );

  const xQuad = xScale(7);   // CVSS = 7
  const yQuad = yScale(0.5); // EPSS = 50%

  // y-axis ticks on log scale
  const yTicks = [0.0001, 0.001, 0.01, 0.1, 0.5, 1.0];
  const xTicks = [0, 2, 4, 6, 7, 8, 10];

  const counts = useMemo(() => {
    const c = { urgent: 0, hyped: 0, asset: 0 };
    for (const p of points) {
      const hi = (p.cvss ?? 0) >= 7;
      const ep = (p.epss ?? 0) >= 0.5;
      if (hi && ep) c.urgent++;
      if (hi && !ep) c.hyped++;
      if (p.asset_count > 0) c.asset++;
    }
    return c;
  }, [points]);

  function onPointMove(e, p) {
    const rect = svgRef.current.getBoundingClientRect();
    setHover({
      p,
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
    });
  }

  return (
    <div className="page">
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12, flexWrap: 'wrap', gap: 12 }}>
        <div>
          <div className="page-title">EPSS × CVSS Scatter</div>
          <div className="page-subtitle">
            Top-right is your work queue — high impact AND high exploit probability.
            {data && <span style={{ marginLeft: 10, color: 'var(--text-muted)' }}>{points.length} of {data.count} plotted</span>}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {[
            ['all',     `All`],
            ['kev',     `KEV`],
            ['poc',     `Public PoC`],
            ['exposed', `On my assets`],
          ].map(([key, label]) => (
            <button
              key={key}
              onClick={() => setFilter(key)}
              style={{
                background: filter === key ? 'rgba(99,102,241,0.25)' : 'rgba(255,255,255,0.05)',
                border: `1px solid ${filter === key ? 'rgba(99,102,241,0.6)' : 'rgba(255,255,255,0.12)'}`,
                color: filter === key ? '#c7d2fe' : '#94a3b8',
                fontSize: 12, fontWeight: 600,
                padding: '6px 12px', borderRadius: 6, cursor: 'pointer',
              }}
            >{label}</button>
          ))}
        </div>
      </div>

      {/* quadrant counts */}
      <div style={{ display: 'flex', gap: 14, marginBottom: 14, flexWrap: 'wrap' }}>
        <span style={{ fontSize: 12, padding: '4px 10px', borderRadius: 6, background: 'rgba(239,68,68,0.12)', color: '#fca5a5', border: '1px solid rgba(239,68,68,0.3)' }}>
          🚨 Urgent (CVSS≥7 & EPSS≥50%): <strong>{counts.urgent}</strong>
        </span>
        <span style={{ fontSize: 12, padding: '4px 10px', borderRadius: 6, background: 'rgba(245,158,11,0.10)', color: '#fcd34d', border: '1px solid rgba(245,158,11,0.25)' }}>
          ⚠️ Hyped (CVSS≥7, EPSS&lt;50%): <strong>{counts.hyped}</strong>
        </span>
        <span style={{ fontSize: 12, padding: '4px 10px', borderRadius: 6, background: 'rgba(59,130,246,0.10)', color: '#93c5fd', border: '1px solid rgba(59,130,246,0.25)' }}>
          🎯 On your assets: <strong>{counts.asset}</strong>
        </span>
      </div>

      <div className="card" style={{ padding: 16, position: 'relative' }}>
        {loading && <div style={{ color: 'var(--text-muted)', padding: 40 }}>Loading scatter…</div>}
        {error && <div style={{ color: '#fca5a5', padding: 40 }}>Failed: {error}</div>}

        {!loading && !error && (
          <svg ref={svgRef} width={W} height={H} style={{ display: 'block', maxWidth: '100%', height: 'auto' }}>
            {/* quadrant fills */}
            <rect x={xQuad} y={PAD.t} width={W - PAD.r - xQuad} height={yQuad - PAD.t}
                  fill="rgba(239,68,68,0.06)" />
            <rect x={PAD.l} y={PAD.t} width={xQuad - PAD.l} height={yQuad - PAD.t}
                  fill="rgba(245,158,11,0.04)" />

            {/* y gridlines */}
            {yTicks.map(t => (
              <g key={`y${t}`}>
                <line x1={PAD.l} x2={W - PAD.r} y1={yScale(t)} y2={yScale(t)}
                      stroke="rgba(255,255,255,0.05)" strokeDasharray="2 3" />
                <text x={PAD.l - 8} y={yScale(t) + 3} textAnchor="end"
                      fill="#64748b" fontSize="10" fontFamily="monospace">
                  {t < 0.01 ? `${(t*100).toFixed(2)}%` : t < 1 ? `${(t*100).toFixed(0)}%` : '100%'}
                </text>
              </g>
            ))}
            {/* x gridlines */}
            {xTicks.map(t => (
              <g key={`x${t}`}>
                <line x1={xScale(t)} x2={xScale(t)} y1={PAD.t} y2={H - PAD.b}
                      stroke="rgba(255,255,255,0.05)" strokeDasharray="2 3" />
                <text x={xScale(t)} y={H - PAD.b + 16} textAnchor="middle"
                      fill="#64748b" fontSize="10" fontFamily="monospace">{t}</text>
              </g>
            ))}

            {/* quadrant lines */}
            <line x1={xQuad} x2={xQuad} y1={PAD.t} y2={H - PAD.b}
                  stroke="rgba(239,68,68,0.5)" strokeWidth="1" strokeDasharray="4 3" />
            <line x1={PAD.l} x2={W - PAD.r} y1={yQuad} y2={yQuad}
                  stroke="rgba(239,68,68,0.5)" strokeWidth="1" strokeDasharray="4 3" />

            {/* axis labels */}
            <text x={PAD.l + PLOT_W / 2} y={H - 8} textAnchor="middle"
                  fill="#94a3b8" fontSize="11" fontWeight="600">CVSS score (impact) →</text>
            <text x={14} y={PAD.t + PLOT_H / 2} textAnchor="middle"
                  fill="#94a3b8" fontSize="11" fontWeight="600"
                  transform={`rotate(-90 14 ${PAD.t + PLOT_H / 2})`}>
              ↑ EPSS (30-day exploit probability, log scale)
            </text>

            {/* quadrant labels */}
            <text x={W - PAD.r - 8} y={PAD.t + 14} textAnchor="end"
                  fill="rgba(239,68,68,0.85)" fontSize="11" fontWeight="700">URGENT</text>
            <text x={PAD.l + 8} y={PAD.t + 14}
                  fill="rgba(245,158,11,0.6)" fontSize="11" fontWeight="600">hyped / cvss-only</text>
            <text x={PAD.l + 8} y={H - PAD.b - 6}
                  fill="rgba(100,116,139,0.7)" fontSize="11">quiet</text>

            {/* points */}
            {ordered.map(p => (
              <circle
                key={p.cve_id}
                cx={xScale(p.cvss)}
                cy={yScale(p.epss)}
                r={radiusFor(p)}
                fill={colorFor(p)}
                fillOpacity={p.asset_count > 0 ? 0.95 : 0.65}
                stroke={p.asset_count > 0 ? '#fff' : 'transparent'}
                strokeWidth={p.asset_count > 0 ? 1.2 : 0}
                style={{ cursor: 'pointer' }}
                onMouseEnter={(e) => onPointMove(e, p)}
                onMouseMove={(e) => onPointMove(e, p)}
                onMouseLeave={() => setHover(null)}
                onClick={() => navigate(`/vulns/${p.cve_id}`)}
              />
            ))}
          </svg>
        )}

        {/* tooltip */}
        {hover && (
          <div style={{
            position: 'absolute',
            left: Math.min(hover.x + 14, W - 220),
            top: Math.max(hover.y - 8, 0),
            background: '#0c1526', border: '1px solid rgba(99,102,241,0.4)',
            borderRadius: 8, padding: '10px 12px', pointerEvents: 'none',
            fontSize: 12, minWidth: 200, boxShadow: '0 8px 20px rgba(0,0,0,0.5)',
            zIndex: 5,
          }}>
            <div style={{ fontFamily: 'monospace', fontWeight: 700, color: '#60a5fa' }}>
              {hover.p.cve_id} {hover.p.kev && <span style={{ color: '#fca5a5', marginLeft: 6 }}>KEV</span>}
            </div>
            <div style={{ color: '#94a3b8', marginTop: 4 }}>
              {hover.p.vendor || '—'} · {hover.p.severity}
            </div>
            <div style={{ marginTop: 6, fontFamily: 'monospace', fontSize: 11, color: '#cbd5e1' }}>
              CVSS <strong>{hover.p.cvss ?? '—'}</strong>
              {' · '}
              EPSS <strong>{hover.p.epss != null ? `${(hover.p.epss * 100).toFixed(1)}%` : '—'}</strong>
            </div>
            {(hover.p.has_msf || hover.p.has_edb) && (
              <div style={{ marginTop: 4, fontSize: 10, color: '#fcd34d' }}>
                {hover.p.has_msf && 'MSF '} {hover.p.has_edb && 'EDB'}
              </div>
            )}
            {hover.p.asset_count > 0 && (
              <div style={{ marginTop: 4, fontSize: 10, color: '#93c5fd' }}>
                ⚠ exposed on {hover.p.asset_count} asset{hover.p.asset_count !== 1 ? 's' : ''}
              </div>
            )}
            <div style={{ marginTop: 6, fontSize: 10, color: '#475569' }}>click to open</div>
          </div>
        )}

        {/* legend */}
        <div style={{ display: 'flex', gap: 16, marginTop: 12, flexWrap: 'wrap', fontSize: 11, color: '#94a3b8' }}>
          <span><span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: '50%', background: '#ef4444', marginRight: 6, verticalAlign: 'middle' }} /> KEV</span>
          <span><span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: '50%', background: '#f97316', marginRight: 6, verticalAlign: 'middle' }} /> Metasploit module</span>
          <span><span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: '50%', background: '#f59e0b', marginRight: 6, verticalAlign: 'middle' }} /> Public PoC</span>
          <span><span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: '50%', background: '#3b82f6', marginRight: 6, verticalAlign: 'middle' }} /> Other</span>
          <span style={{ marginLeft: 14 }}>● size = # of your assets affected</span>
        </div>
      </div>
    </div>
  );
}
