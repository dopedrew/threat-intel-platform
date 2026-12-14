import React from 'react';
import { VIEW_W, VIEW_H, COUNTRY_SHAPES, COUNTRY_CENTROIDS } from '../data/worldPaths';

const BASE = import.meta.env.VITE_API_BASE || '';
const WINDOWS = [
  { id: '24h', label: '24H' },
  { id: '7d',  label: '7D'  },
  { id: '30d', label: '30D' },
  { id: '90d', label: '90D' },
];
const REFRESH_MS = 30000;   // how often we re-pull the window from the API
const EMIT_MS    = 550;     // cadence of the replay stream
const LIFE_MS    = 5200;    // how long an arc lives on the map
const FEED_MAX   = 26;      // rows kept in the live feed
const STREAM_N   = 200;     // events pulled per refresh

// Where the arcs terminate: our own collector / infra (Ohio). Same
// equirectangular projection the country paths were compiled with.
const HOME = { x: (-82.9 + 180) / 360 * VIEW_W, y: (90 - 40.4) / 180 * VIEW_H, label: 'C3 · Ohio' };

const COUNTRY_NAMES = Object.fromEntries(
  COUNTRY_SHAPES.filter(s => s.cc).map(s => [s.cc, s.name])
);

function useAttackMap(window_) {
  const [data, setData] = React.useState(null);
  const [error, setError] = React.useState(null);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async (quiet) => {
    if (!quiet) setLoading(true);
    try {
      const res = await fetch(`${BASE}/api/attackmap?window=${window_}&limit=${STREAM_N}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setData(await res.json());
      setError(null);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [window_]);

  React.useEffect(() => {
    load(false);
    const t = setInterval(() => load(true), REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  return { data, error, loading };
}

/** Quadratic arc from an origin centroid to HOME, bowed away from the midpoint. */
function arcPath(from) {
  const mx = (from.x + HOME.x) / 2;
  const my = (from.y + HOME.y) / 2;
  const dx = HOME.x - from.x;
  const dy = HOME.y - from.y;
  const dist = Math.hypot(dx, dy) || 1;
  const lift = Math.min(110, dist * 0.34);   // long hops bow more
  const cx = mx - (dy / dist) * lift;
  const cy = my + (dx / dist) * lift;
  return { d: `M${from.x} ${from.y} Q${cx} ${cy} ${HOME.x} ${HOME.y}`, dist };
}

const fmt = (n) => (n === null || n === undefined ? '—' : Number(n).toLocaleString());

function clock(ts) {
  if (!ts) return '--:--:--';
  const d = new Date(ts);
  return d.toTimeString().slice(0, 8);
}

function timeAgo(ts) {
  if (!ts) return '';
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/**
 * Replays the window's real events as a continuous stream: every EMIT_MS one
 * event is taken off the queue, drawn as an arc into our node, and pushed onto
 * the feed. Nothing is synthesised — the queue is the API payload, cycled.
 */
function useEventStream(data, paused) {
  const [arcs, setArcs] = React.useState([]);
  const [feed, setFeed] = React.useState([]);
  const queue  = React.useRef([]);
  const cursor = React.useRef(0);
  const seq    = React.useRef(0);

  React.useEffect(() => {
    if (!data) return;
    // The API returns newest-first; replay oldest-first so the feed clock runs
    // forward instead of walking backwards in time.
    const sightings = (data.recent || [])
      .filter(r => r.cc && COUNTRY_CENTROIDS[r.cc])
      .slice()
      .reverse()
      .map(r => ({
        kind: 'sighting',
        cc: r.cc,
        name: r.signature || 'unclassified',
        type: (r.file_type || 'file').toLowerCase(),
        at: r.occurred_at,
      }));
    const strikes = (data.strikes || [])
      .filter(s => s.cc && COUNTRY_CENTROIDS[s.cc])
      .slice()
      .reverse()
      .map(s => ({
        kind: 'strike',
        cc: s.cc,
        name: `honeypot · ${s.token_type || 'hit'}`,
        type: s.src_ip,
        at: s.triggered_at,
      }));

    // Interleave so the rare strikes are spread through the replay instead of
    // arriving as one clump at the front.
    const merged = [];
    const every = strikes.length ? Math.ceil(sightings.length / strikes.length) : 0;
    let si = 0;
    sightings.forEach((ev, i) => {
      merged.push(ev);
      if (every && i > 0 && i % every === 0 && si < strikes.length) merged.push(strikes[si++]);
    });
    while (si < strikes.length) merged.push(strikes[si++]);

    queue.current = merged;
    cursor.current = 0;
  }, [data]);

  React.useEffect(() => {
    if (paused) return undefined;
    const t = setInterval(() => {
      const q = queue.current;
      if (!q.length) return;
      const ev = q[cursor.current % q.length];
      cursor.current += 1;

      const c = COUNTRY_CENTROIDS[ev.cc];
      const { d, dist } = arcPath({ x: c[0], y: c[1] });
      const dur = Math.min(3.4, 1.1 + dist / 320);
      const arc = { ...ev, id: ++seq.current, d, dur, x: c[0], y: c[1] };

      setArcs(prev => [...prev.slice(-28), arc]);
      setFeed(prev => [arc, ...prev].slice(0, FEED_MAX));
      setTimeout(() => setArcs(prev => prev.filter(a => a.id !== arc.id)), LIFE_MS);
    }, EMIT_MS);
    return () => clearInterval(t);
  }, [paused]);

  return { arcs, feed };
}

export default function AttackMap() {
  const [win, setWin] = React.useState('7d');
  const [paused, setPaused] = React.useState(false);
  const { data, error, loading } = useAttackMap(win);
  const { arcs, feed } = useEventStream(data, paused);

  const origins   = React.useMemo(() => data?.origins || [], [data]);
  const families  = data?.families || [];
  const filetypes = data?.filetypes || [];
  const totals    = data?.totals || {};

  const maxCount = origins.length ? Math.max(...origins.map(o => o.count)) : 1;
  const byCc = React.useMemo(
    () => Object.fromEntries(origins.map(o => [o.cc, o.count])),
    [origins]
  );
  const maxFam = families.length ? families[0].count : 1;
  const maxFt  = filetypes.length ? filetypes[0].count : 1;

  const intensity = (cc) => {
    const c = byCc[cc];
    if (!c) return 0;
    // log scale — a handful of countries dominate raw volume
    return Math.min(1, Math.log10(1 + c) / Math.log10(1 + maxCount));
  };

  const unplacedStrikes = (data?.strikes || []).filter(s => !s.cc || !COUNTRY_CENTROIDS[s.cc]).length;

  return (
    <div className="tmap">
      <div className="tmap-bar">
        <div className="tmap-brand">
          <span className="tmap-live"><i /> LIVE</span>
          <span className="tmap-title">THREAT MAP</span>
          <span className="tmap-sub">
            {loading && !data ? 'connecting…' : `streaming ${fmt(Math.min(STREAM_N, (data?.recent || []).length))} most recent events`}
            {data?.generated_at && <> · refreshed {timeAgo(data.generated_at)}</>}
          </span>
        </div>
        <div className="tmap-controls">
          <button className={`tmap-btn ${paused ? 'on' : ''}`} onClick={() => setPaused(p => !p)}>
            {paused ? '▶ RESUME' : '❚❚ PAUSE'}
          </button>
          <div className="tmap-wins">
            {WINDOWS.map(w => (
              <button
                key={w.id}
                className={`tmap-btn ${win === w.id ? 'on' : ''}`}
                onClick={() => setWin(w.id)}
              >{w.label}</button>
            ))}
          </div>
        </div>
      </div>

      {error && <div className="tmap-error">Failed to load map data: {error}</div>}

      <div className="tmap-stage">
        <div className="tmap-globe">
          {/* Cropped to ~83N–62S: the poles are empty ocean and just add dead space. */}
          <svg viewBox={`0 19 ${VIEW_W} ${VIEW_H - 97}`} className="tmap-svg" role="img"
               aria-label="World map of geolocated threat activity">
            <defs>
              <radialGradient id="tmHome">
                <stop offset="0%"   stopColor="#ff3b47" stopOpacity="0.5" />
                <stop offset="100%" stopColor="#ff3b47" stopOpacity="0" />
              </radialGradient>
              <radialGradient id="tmHot">
                <stop offset="0%"   stopColor="#38e8ff" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#38e8ff" stopOpacity="0" />
              </radialGradient>
              <filter id="tmGlow" x="-50%" y="-50%" width="200%" height="200%">
                <feGaussianBlur stdDeviation="2.2" result="b" />
                <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
              </filter>
            </defs>

            <rect x="0" y="0" width={VIEW_W} height={VIEW_H} className="tmap-ocean" />

            {/* graticule — pure decoration, keeps the empty ocean from reading flat */}
            <g className="tmap-grid">
              {Array.from({ length: 11 }, (_, i) => (
                <line key={`h${i}`} x1="0" x2={VIEW_W} y1={i * VIEW_H / 10} y2={i * VIEW_H / 10} />
              ))}
              {Array.from({ length: 19 }, (_, i) => (
                <line key={`v${i}`} y1="0" y2={VIEW_H} x1={i * VIEW_W / 18} x2={i * VIEW_W / 18} />
              ))}
            </g>

            {/* landmasses, shaded by sighting volume */}
            <g>
              {COUNTRY_SHAPES.map((s, i) => {
                const t = s.cc ? intensity(s.cc) : 0;
                return (
                  <path
                    key={`${s.cc || 'x'}-${i}`}
                    d={s.d}
                    className="tmap-country"
                    style={t > 0 ? { fill: `rgb(${18 + t ** 2 * 34}, ${52 + t ** 2 * 112}, ${84 + t ** 2 * 136})` } : undefined}
                  >
                    <title>{`${s.name}${byCc[s.cc] ? ` — ${fmt(byCc[s.cc])} sightings` : ''}`}</title>
                  </path>
                );
              })}
            </g>

            {/* standing hotspots for every country in the window */}
            <g>
              {origins.map(o => {
                const c = COUNTRY_CENTROIDS[o.cc];
                if (!c) return null;
                const t = intensity(o.cc);
                return (
                  <g key={o.cc}>
                    <circle cx={c[0]} cy={c[1]} r={6 + t * 22} fill="url(#tmHot)" />
                    <circle cx={c[0]} cy={c[1]} r={1.4 + t * 3.2} className="tmap-hotspot">
                      <title>{`${COUNTRY_NAMES[o.cc] || o.cc} — ${fmt(o.count)} sightings`}</title>
                    </circle>
                  </g>
                );
              })}
            </g>

            {/* the live stream */}
            <g className="tmap-arcs" filter="url(#tmGlow)">
              {arcs.map(a => (
                <g key={a.id} className={`tmap-arc-g tmap-${a.kind}`} style={{ '--dur': `${a.dur}s` }}>
                  <path d={a.d} className="tmap-trace" pathLength="1" />
                  <path d={a.d} className="tmap-comet" pathLength="1" />
                  <circle cx={a.x} cy={a.y} r="2" className="tmap-launch" />
                  <circle cx={a.x} cy={a.y} r="2" className="tmap-launch-ring" />
                  <circle cx={HOME.x} cy={HOME.y} r="3" className="tmap-impact"
                          style={{ animationDelay: `${a.dur}s` }} />
                </g>
              ))}
            </g>

            {/* our node */}
            <g>
              <circle cx={HOME.x} cy={HOME.y} r="30" fill="url(#tmHome)" />
              <circle cx={HOME.x} cy={HOME.y} r="4" className="tmap-home" />
              <circle cx={HOME.x} cy={HOME.y} r="4" className="tmap-home-ping" />
              <title>{HOME.label}</title>
            </g>
          </svg>

          <div className="tmap-vignette" />

          <div className="tmap-hud">
            <div className="tmap-stat">
              <span className="tmap-stat-n">{fmt(totals.sample_events)}</span>
              <span className="tmap-stat-l">sightings · {win}</span>
            </div>
            <div className="tmap-stat">
              <span className="tmap-stat-n">{fmt(totals.sightings_24h)}</span>
              <span className="tmap-stat-l">last 24h</span>
            </div>
            <div className="tmap-stat">
              <span className="tmap-stat-n">{fmt(totals.sample_countries)}</span>
              <span className="tmap-stat-l">countries</span>
            </div>
            <div className="tmap-stat">
              <span className="tmap-stat-n hot">{fmt(totals.strike_events)}</span>
              <span className="tmap-stat-l">honeypot strikes</span>
            </div>
          </div>

          <div className="tmap-legend">
            <span><i className="sw-sight" /> malware sighting</span>
            <span><i className="sw-strike" /> honeypot strike</span>
            <span><i className="sw-home" /> our infra</span>
          </div>

          {loading && !data && <div className="tmap-loading">Loading map…</div>}
        </div>

        <div className="tmap-feed">
          <div className="tmap-feed-head">
            <span>LIVE FEED</span>
            <span className="tmap-feed-cols">TIME · THREAT · TYPE · SRC</span>
          </div>
          <div className="tmap-feed-body">
            {feed.length === 0 && <div className="tmap-empty">Waiting for events…</div>}
            {feed.map(f => (
              <div className={`tmap-row tmap-${f.kind}`} key={f.id}>
                <span className="tmap-t">{clock(f.at)}</span>
                <span className="tmap-name" title={f.name}>{f.name}</span>
                <span className="tmap-type" title={f.type}>{f.type}</span>
                <span className="tmap-src" title={COUNTRY_NAMES[f.cc] || f.cc}>{f.cc}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="tmap-panels">
        <div className="tmap-panel">
          <div className="tmap-panel-head">TOP ORIGIN COUNTRIES</div>
          {origins.length === 0 && <div className="tmap-empty">No geolocated activity in this window.</div>}
          {origins.slice(0, 10).map(o => (
            <div className="tmap-brow" key={o.cc}>
              <span className="tmap-cc">{o.cc}</span>
              <span className="tmap-bname">{COUNTRY_NAMES[o.cc] || o.cc}</span>
              <span className="tmap-track"><i style={{ width: `${(o.count / maxCount) * 100}%` }} /></span>
              <span className="tmap-num">{fmt(o.count)}</span>
            </div>
          ))}
        </div>

        <div className="tmap-panel">
          <div className="tmap-panel-head">TOP MALWARE FAMILIES</div>
          {families.length === 0 && <div className="tmap-empty">No classified samples in this window.</div>}
          {families.slice(0, 10).map(f => (
            <div className="tmap-brow" key={f.name}>
              <span className="tmap-bname wide">{f.name}</span>
              <span className="tmap-track"><i style={{ width: `${(f.count / maxFam) * 100}%` }} /></span>
              <span className="tmap-num">{fmt(f.count)}</span>
            </div>
          ))}
        </div>

        <div className="tmap-panel">
          <div className="tmap-panel-head">TOP FILE TYPES</div>
          {filetypes.length === 0 && <div className="tmap-empty">Nothing in this window.</div>}
          {filetypes.slice(0, 10).map(f => (
            <div className="tmap-brow" key={f.name}>
              <span className="tmap-bname wide">{f.name}</span>
              <span className="tmap-track"><i style={{ width: `${(f.count / maxFt) * 100}%` }} /></span>
              <span className="tmap-num">{fmt(f.count)}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="tmap-note">
        Two distinct layers, deliberately not merged. <strong>Sightings</strong> (cyan) are
        malware samples observed in a country (MalwareBazaar <code>origin_country</code>) and
        ingested by our collector: they are not attacks against us. <strong>Strikes</strong> (red)
        are honeypot hits, unsolicited traffic against our own infrastructure. The stream replays
        the real events in the selected window at a fixed cadence; timestamps are each event&rsquo;s own.
        {unplacedStrikes > 0 && <> {unplacedStrikes} strike(s) had no mappable country.</>}
      </div>
    </div>
  );
}
