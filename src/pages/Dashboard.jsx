import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useApi } from '../hooks/useApi';

/* ── helpers ──────────────────────────────────────────────────────────────── */
function fmt(n) { return n == null ? '—' : Number(n).toLocaleString(); }

/**
 * Liveness of the intel feed, derived from the newest item actually on screen.
 *
 * This badge used to be the hardcoded string "live feed", which rendered the
 * same whether ingestion ran a minute ago or died months ago. It was only ever
 * telling the truth by luck. Thresholds are generous because the feed is
 * event-driven, not a heartbeat: a quiet hour is normal, a quiet day is not.
 */
function feedLiveness(feed) {
  const newest = (feed || [])
    .map(i => new Date(i.occurred_at).getTime())
    .filter(t => Number.isFinite(t))
    .sort((a, b) => b - a)[0];
  if (!newest) return { label: 'no data', color: '#8A94A6', title: 'No intel items returned' };
  const mins = Math.floor((Date.now() - newest) / 6e4);
  const seen = `newest item ${ago(new Date(newest))} old`;
  if (mins <= 120)  return { label: 'live',          color: '#3FB950', title: seen };
  if (mins <= 720)  return { label: `${ago(new Date(newest))} old`, color: '#D29922', title: seen };
  return              { label: `stale · ${ago(new Date(newest))}`,  color: '#F85149', title: seen };
}

function ago(d) {
  if (!d) return '';
  const diff = Math.floor((Date.now() - new Date(d).getTime()) / 6e4);
  if (diff < 1)    return 'just now';
  if (diff < 60)   return `${diff}m`;
  if (diff < 1440) return `${Math.floor(diff / 60)}h`;
  return `${Math.floor(diff / 1440)}d`;
}

const TIMEFRAMES = [
  { key: '24h', days: 1 },
  { key: '7d',  days: 7 },
  { key: '30d', days: 30 },
  { key: '90d', days: 90 },
];

const SEV_CLASS = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', NONE: 'none' };
const SEV_BAR = {
  MEDIUM: '#D97706', HIGH: '#EA580C', CRITICAL: '#DC2626', LOW: '#64748B', NONE: '#CBD3DD',
};
const LEVEL_COLOR = { CRITICAL: '#DC2626', HIGH: '#EA580C', MODERATE: '#D97706', LOW: '#16A34A' };

function epssBand(pct) {
  if (pct >= 75) return '#DC2626';
  if (pct >= 50) return '#EA580C';
  return '#64748B';
}

/* feed type → terminal tag color */
function feedTag(type = '') {
  const t = String(type).toLowerCase();
  if (/(malware|hash|sha|md5|payload|sample)/.test(t)) return { label: (type || 'MALWARE').toUpperCase(), color: '#FF6B6B' };
  if (/(ip|addr)/.test(t))                              return { label: (type || 'IP').toUpperCase(), color: '#F59E0B' };
  if (/(cve|vuln|advisory)/.test(t))                    return { label: (type || 'CVE').toUpperCase(), color: '#F59E0B' };
  return { label: (type || 'URL').toUpperCase(), color: '#00E05A' };
}

/* ── KPI tile ─────────────────────────────────────────────────────────────── */
function Tile({ label, value, delta, period }) {
  const up = delta > 0;
  return (
    <div className="tile">
      <div className="tile-label">{label}</div>
      <div className="tile-row">
        <span className="tile-value">{fmt(value)}</span>
        <span className="tile-delta" style={{ color: up ? 'var(--accent-green-text)' : 'var(--muted-2,#9AA3B0)' }}>
          {up ? `+${Number(delta).toLocaleString()}` : delta === 0 || delta == null ? '0' : Number(delta).toLocaleString()}
        </span>
        <span className="tile-period">{period}</span>
      </div>
    </div>
  );
}

/* ── main ─────────────────────────────────────────────────────────────────── */
export default function Dashboard() {
  const [timeframe, setTimeframe] = useState('30d');
  const [exposureFilter, setExposureFilter] = useState('All');
  const tf = TIMEFRAMES.find(t => t.key === timeframe) || TIMEFRAMES[2];

  const { data: stats }         = useApi('/api/stats');
  const { data: threat }        = useApi('/api/threat-level');
  const { data: vulnTrends }    = useApi('/api/vulns/trends');
  // 60s poll: this panel claims to be live, so it has to actually be.
  const { data: feed }          = useApi('/api/feed?limit=6', [], 60_000);
  const { data: exposureStats } = useApi('/api/exposure/stats');
  const { data: exposure }      = useApi('/api/exposure?limit=8');
  const { data: trends }        = useApi(
    `/api/trends?days=${tf.days}&keys=kev_count,exposed_kev,with_public_poc,total_iocs,recent_kev_30d,exposed_with_poc`
  );

  /* KPI series helpers */
  const series = (key) => (trends || []).map(t => Number(t.metrics?.[key] ?? 0));
  const latest = (key) => { const s = series(key); return s.length ? s[s.length - 1] : 0; };
  const delta  = (key) => { const s = series(key); return s.length >= 2 ? s[s.length - 1] - s[0] : 0; };

  const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'];
  const sevData = useMemo(() => (vulnTrends?.bySeverity || [])
    .map(r => ({ severity: String(r.severity || '').toUpperCase(), count: Number(r.count) }))
    .filter(r => SEV_ORDER.includes(r.severity))
    .sort((a, b) => b.count - a.count), [vulnTrends]);
  const sevMax  = useMemo(() => Math.max(1, ...sevData.map(d => d.count)), [sevData]);
  const vendorData = useMemo(() => (vulnTrends?.byVendor || []).slice(0, 8).map(r => ({ vendor: r.vendor, count: Number(r.count) })), [vulnTrends]);
  const vendorMax  = useMemo(() => Math.max(1, ...vendorData.map(d => d.count)), [vendorData]);

  /* exposure filter */
  const rows = exposure || [];
  const visibleRows = useMemo(() => rows.filter(v => {
    const epss = v.epss_score != null ? Number(v.epss_score) * 100 : 0;
    switch (exposureFilter) {
      case 'KEV':       return !!v.kev;
      case 'Critical':  return String(v.severity).toUpperCase() === 'CRITICAL';
      case 'High EPSS': return epss >= 75;
      default:          return true;
    }
  }), [rows, exposureFilter]);

  const level = threat?.level || 'MODERATE';
  const score = threat?.score ?? 0;
  const levelColor = LEVEL_COLOR[level] || '#D97706';

  return (
    <div className="dash">

      {/* ── page heading + timeframe ── */}
      <div className="dash-head">
        <div>
          <div className="dash-title">Security Dashboard</div>
          <div className="dash-sub">Top-to-bottom reading order is priority order — overall risk, what changed, what hits you.</div>
        </div>
        <div className="seg">
          {TIMEFRAMES.map(t => (
            <button
              key={t.key}
              className={timeframe === t.key ? 'active' : ''}
              onClick={() => setTimeframe(t.key)}
            >{t.key}</button>
          ))}
        </div>
      </div>

      {/* ── Hero row: Threat Level + KPI tiles ── */}
      <div className="hero-row">
        <div className="threat-card">
          <div className="threat-eyebrow">Threat Level</div>
          <div className="threat-score-row">
            <span className="threat-score">{score}</span>
            <span className="threat-of">/ 100</span>
            <span className="threat-pill" style={{ background: `${levelColor}2e` }}>
              <span className="threat-pill-dot" style={{ background: levelColor }} />
              <span style={{ color: levelColor }}>{level}</span>
            </span>
          </div>
          <div className="threat-gauge"><div className="threat-gauge-fill" style={{ width: `${Math.min(100, score)}%` }} /></div>
          <div className="threat-caption">
            {level === 'CRITICAL' || level === 'HIGH' ? 'Elevated' : 'Nominal'} — <b>{fmt(exposureStats?.exposed_kev)} exposed KEV</b> on your assets,{' '}
            {fmt(exposureStats?.exposed_high_poc)} with public PoC.
          </div>
        </div>

        <div className="kpi-tiles">
          <Tile label="KEV total"       value={latest('kev_count')}        delta={delta('kev_count')}        period={timeframe} />
          <Tile label="Recent KEV"      value={latest('recent_kev_30d')}   delta={delta('recent_kev_30d')}   period={timeframe} />
          <Tile label="Exposed KEV"     value={latest('exposed_kev')}      delta={delta('exposed_kev')}      period={timeframe} />
          <Tile label="Exposed + PoC"   value={latest('exposed_with_poc')} delta={delta('exposed_with_poc')} period={timeframe} />
          <Tile label="With public PoC" value={latest('with_public_poc')}  delta={delta('with_public_poc')}  period={timeframe} />
          <Tile label="IOCs total"      value={latest('total_iocs')}       delta={delta('total_iocs')}       period={timeframe} />
        </div>
      </div>

      {/* ── Exposure + Intel row ── */}
      <div className="expo-row">
        <div className="panel">
          <div className="panel-head">
            <div>
              <div className="panel-title">Your Exposure</div>
              <div className="panel-sub">Priority — KEV · exploit · high EPSS</div>
            </div>
            <Link to="/vulns?sort=priority" className="panel-link">View all →</Link>
          </div>

          <div className="chip-strip">
            <span className="chip"><span className="chip-k">exposed assets</span><span className="chip-v">{fmt(exposureStats?.exposed_assets)}/{fmt(exposureStats?.total_assets)}</span></span>
            <span className="chip"><span className="chip-k">KEV hits</span><span className="chip-v">{fmt(exposureStats?.exposed_kev)}</span></span>
            <span className="chip"><span className="chip-k">high + PoC</span><span className="chip-v">{fmt(exposureStats?.exposed_high_poc)}</span></span>
            <span className="chip"><span className="chip-k">total CVEs</span><span className="chip-v">{fmt(exposureStats?.exposing_cves)}</span></span>
          </div>

          <div className="filter-row">
            {['All', 'KEV', 'Critical', 'High EPSS'].map(f => (
              <button key={f} className={`fchip${exposureFilter === f ? ' active' : ''}`} onClick={() => setExposureFilter(f)}>{f}</button>
            ))}
          </div>

          <div className="expo-table">
            <div className="expo-th">
              <span>CVE</span><span>SEVERITY</span><span>EPSS</span><span>EXPLOIT</span><span>AFFECTS ASSET</span>
            </div>
            {!visibleRows.length ? (
              <div className="expo-empty">Nothing exposed — or no rows match this filter.</div>
            ) : visibleRows.map(v => {
              const epss = v.epss_score != null ? Number(v.epss_score) * 100 : null;
              const band = epss != null ? epssBand(epss) : '#9AA3B0';
              const sevC = SEV_CLASS[String(v.severity).toUpperCase()] || 'none';
              return (
                <div className="expo-tr" key={v.cve_id}>
                  <span className="expo-cve">{v.cve_id}</span>
                  <span className="expo-sev">
                    {v.kev && <span className="b-kev">KEV</span>}
                    <span className={`b-sev ${sevC}`}>{v.severity}</span>
                  </span>
                  <span className="expo-epss">
                    <span className="epss-num" style={{ color: band }}>{epss != null ? `${epss.toFixed(1)}%` : '—'}</span>
                    <span className="epss-track"><span className="epss-fill" style={{ width: `${epss || 0}%`, background: band }} /></span>
                  </span>
                  <span className="expo-exploit">
                    {v.has_metasploit_module && <span className="x-tag">MSF</span>}
                    {v.has_exploit_db && <span className="x-tag">EDB</span>}
                    {!v.has_metasploit_module && !v.has_exploit_db && <span className="x-none">—</span>}
                  </span>
                  <span className="expo-asset">{(v.asset_names || []).filter(Boolean).join(', ') || '—'}</span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Recent Intel terminal */}
        <div className="term">
          <div className="term-head">
            <span className="term-title">recent_intel</span>
            {(() => { const lv = feedLiveness(feed); return (
                <span className="term-live" style={{ color: lv.color }} title={lv.title}>
                  ⏱ {lv.label}
                </span>
              ); })()}
          </div>
          {!feed?.length ? (
            <div className="term-empty">no recent intel</div>
          ) : feed.slice(0, 4).map((item, i) => {
            const tag = feedTag(item.type);
            return (
              <div className="term-item" key={item.id ?? i}>
                <div className="term-top">
                  <span className="term-tag" style={{ borderColor: tag.color, color: tag.color }}>{tag.label}</span>
                  <span className="term-ago">{ago(item.occurred_at)} ago</span>
                </div>
                <div className="term-val">{item.title || item.ref_id || item.description || '—'}</div>
                <div className="term-src">{item.source}</div>
              </div>
            );
          })}
          <Link to="/feed" className="term-foot">view all intel →</Link>
        </div>
      </div>

      {/* ── Bottom row: severity · vendors · landscape ── */}
      <div className="bottom-row">

        <div className="panel">
          <div className="panel-head simple"><span className="panel-title">CVEs by Severity</span></div>
          <div className="panel-body">
            {sevData.map(d => (
              <div className="sev-block" key={d.severity}>
                <div className="sev-line">
                  <span className="sev-label">{d.severity}</span>
                  <span className="sev-count">{fmt(d.count)}</span>
                </div>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${Math.max(1, (d.count / sevMax) * 100)}%`, background: SEV_BAR[String(d.severity).toUpperCase()] || '#CBD3DD' }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="panel">
          <div className="panel-head simple"><span className="panel-title">Top Affected Vendors</span></div>
          <div className="panel-body">
            {vendorData.map(d => (
              <div className="vendor-row" key={d.vendor}>
                <span className="vendor-name">{d.vendor}</span>
                <span className="bar-track"><span className="bar-fill" style={{ width: `${(d.count / vendorMax) * 100}%`, background: 'var(--accent-green)' }} /></span>
                <span className="vendor-count">{fmt(d.count)}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="panel">
          <div className="panel-head simple"><span className="panel-title">Threat Landscape</span></div>
          <div className="landscape">
            <div className="ls-cell"><div className="ls-label">Total CVEs</div><div className="ls-value">{fmt(stats?.total_vulns)}</div><div className="ls-sub" /></div>
            <div className="ls-cell"><div className="ls-label">KEV listed</div><div className="ls-value">{fmt(stats?.kev_count)}</div><div className="ls-sub" /></div>
            <div className="ls-cell"><div className="ls-label">Critical</div><div className="ls-value">{fmt(stats?.critical_count)}</div><div className="ls-sub" /></div>
            <div className="ls-cell"><div className="ls-label">Public PoC</div><div className="ls-value">{fmt(stats?.poc_count)}</div><div className="ls-sub">ExploitDB + Metasploit</div></div>
            <div className="ls-cell"><div className="ls-label">EPSS &gt; 50%</div><div className="ls-value">{fmt(stats?.high_epss_count)}</div><div className="ls-sub">High exploit prob.</div></div>
            <div className="ls-cell"><div className="ls-label">IOCs · 24h</div><div className="ls-value">{fmt(stats?.ioc_today)}</div><div className="ls-sub" /></div>
          </div>
        </div>
      </div>
    </div>
  );
}
