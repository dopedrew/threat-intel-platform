import React, { useState } from 'react';
import { useApi } from '../hooks/useApi';

const SEV_COLORS = {
  CRITICAL: { bg: 'rgba(239,68,68,.2)',   text: '#fca5a5', border: 'rgba(239,68,68,.4)'   },
  HIGH:     { bg: 'rgba(245,158,11,.2)',  text: '#fcd34d', border: 'rgba(245,158,11,.4)'  },
  MEDIUM:   { bg: 'rgba(99,102,241,.2)',  text: '#a5b4fc', border: 'rgba(99,102,241,.4)'  },
  LOW:      { bg: 'rgba(100,116,139,.2)', text: '#94a3b8', border: 'rgba(100,116,139,.4)' },
};
const STATUS_COLORS = {
  open:          { bg: 'rgba(239,68,68,.15)',   text: '#fca5a5' },
  investigating: { bg: 'rgba(245,158,11,.15)',  text: '#fcd34d' },
  resolved:      { bg: 'rgba(52,211,153,.15)',  text: '#6ee7b7' },
  closed:        { bg: 'rgba(100,116,139,.15)', text: '#94a3b8' },
};

function Badge({ val, map, fallback = {} }) {
  const c = map[val?.toUpperCase?.() || val] || fallback;
  return (
    <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 9px', borderRadius: '999px',
      background: c.bg || 'rgba(255,255,255,.07)', color: c.text || '#94a3b8',
      border: c.border ? `1px solid ${c.border}` : 'none' }}>
      {val || '—'}
    </span>
  );
}

/* ── Detail modal ────────────────────────────────────────────────────────── */
function IncidentModal({ incident, onClose, onUpdated }) {
  const [status, setStatus] = useState(incident.status || 'open');
  const [saving, setSaving] = useState(false);

  async function updateStatus(newStatus) {
    setSaving(true);
    try {
      const r = await fetch(`/api/incidents/${incident.id}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: newStatus, resolved_at: newStatus === 'resolved' ? new Date().toISOString() : null }),
      });
      if (r.ok) { setStatus(newStatus); onUpdated?.(); }
    } finally { setSaving(false); }
  }

  const fmtDate = d => d ? new Date(d).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' }) : '—';
  const arr = v => Array.isArray(v) ? v : (v ? [v] : []);

  return (
    <div style={{ position:'fixed', inset:0, zIndex:50, display:'flex', alignItems:'center', justifyContent:'center',
      background:'rgba(0,0,0,.75)', backdropFilter:'blur(8px)' }} onClick={onClose}>
      <div style={{ background:'#0c1526', border:'1px solid rgba(255,255,255,.12)', borderRadius:'16px',
        width:'680px', maxWidth:'95vw', maxHeight:'85vh', display:'flex', flexDirection:'column',
        boxShadow:'0 30px 60px rgba(0,0,0,.7)' }} onClick={e => e.stopPropagation()}>

        {/* Header */}
        <div style={{ padding:'22px 26px 16px', borderBottom:'1px solid rgba(255,255,255,.08)' }}>
          <div style={{ display:'flex', justifyContent:'space-between', alignItems:'flex-start', gap:'12px' }}>
            <div style={{ flex:1 }}>
              <div style={{ display:'flex', gap:'8px', marginBottom:'8px', flexWrap:'wrap' }}>
                <Badge val={incident.severity} map={SEV_COLORS} />
                <Badge val={status} map={STATUS_COLORS} />
                {incident.type && <span style={{ fontSize:'11px', color:'#64748b', fontWeight:600 }}>{incident.type}</span>}
              </div>
              <div style={{ fontSize:'19px', fontWeight:800, color:'#f1f5f9', lineHeight:1.25 }}>{incident.title}</div>
              <div style={{ fontSize:'12px', color:'#475569', marginTop:'5px' }}>
                {incident.source && <span>Source: {incident.source} · </span>}
                Occurred: {fmtDate(incident.occurred_at)}
                {incident.resolved_at && <span> · Resolved: {fmtDate(incident.resolved_at)}</span>}
              </div>
            </div>
            <button onClick={onClose} style={{ background:'none', border:'none', color:'#475569', fontSize:'22px', cursor:'pointer', flexShrink:0 }}>✕</button>
          </div>
        </div>

        {/* Body */}
        <div style={{ overflowY:'auto', padding:'20px 26px 24px', flex:1 }}>
          {/* Status update */}
          <div style={{ display:'flex', gap:'8px', marginBottom:'20px', flexWrap:'wrap' }}>
            {['open','investigating','resolved','closed'].map(s => (
              <button key={s} disabled={saving || status === s} onClick={() => updateStatus(s)}
                style={{ fontSize:'12px', fontWeight:700, padding:'6px 14px', borderRadius:'8px', cursor:'pointer',
                  background: status === s ? 'rgba(99,102,241,.3)' : 'rgba(255,255,255,.05)',
                  color: status === s ? '#a5b4fc' : '#64748b',
                  border: status === s ? '1px solid rgba(99,102,241,.5)' : '1px solid rgba(255,255,255,.08)',
                  textTransform:'capitalize' }}>
                {s}
              </button>
            ))}
          </div>

          {/* Summary */}
          {incident.summary && (
            <Section title="Summary">
              <p style={{ fontSize:'13px', color:'#94a3b8', lineHeight:1.6, margin:0 }}>{incident.summary}</p>
            </Section>
          )}

          {/* Affected Systems */}
          {arr(incident.affected_systems).length > 0 && (
            <Section title="Affected Systems">
              <TagList items={arr(incident.affected_systems)} color="#fcd34d" />
            </Section>
          )}

          {/* CVEs */}
          {arr(incident.cves).length > 0 && (
            <Section title="Related CVEs">
              <TagList items={arr(incident.cves)} color="#f87171" mono />
            </Section>
          )}

          {/* Actors */}
          {arr(incident.actors).length > 0 && (
            <Section title="Threat Actors">
              <TagList items={arr(incident.actors)} color="#c084fc" />
            </Section>
          )}

          {/* MITRE Techniques */}
          {arr(incident.mitre_techniques).length > 0 && (
            <Section title="MITRE Techniques">
              <TagList items={arr(incident.mitre_techniques)} color="#60a5fa" mono />
            </Section>
          )}

          {/* Notes */}
          {incident.notes && (
            <Section title="Notes">
              <p style={{ fontSize:'13px', color:'#94a3b8', lineHeight:1.6, margin:0,
                background:'rgba(255,255,255,.03)', borderRadius:'8px', padding:'10px 12px',
                border:'1px solid rgba(255,255,255,.06)' }}>{incident.notes}</p>
            </Section>
          )}

          {/* Source link */}
          {incident.source_url && (
            <a href={incident.source_url} target="_blank" rel="noreferrer"
              style={{ display:'inline-flex', alignItems:'center', gap:'6px', marginTop:'16px',
                padding:'8px 16px', background:'rgba(99,102,241,.15)', borderRadius:'8px',
                border:'1px solid rgba(99,102,241,.3)', color:'#a5b4fc', fontSize:'13px',
                fontWeight:600, textDecoration:'none' }}>↗ Source</a>
          )}
        </div>
      </div>
    </div>
  );
}

function Section({ title, children }) {
  return (
    <div style={{ marginBottom:'18px' }}>
      <div style={{ fontSize:'10px', fontWeight:800, color:'#475569', letterSpacing:'.1em',
        textTransform:'uppercase', marginBottom:'8px' }}>{title}</div>
      {children}
    </div>
  );
}

function TagList({ items, color, mono }) {
  return (
    <div style={{ display:'flex', flexWrap:'wrap', gap:'6px' }}>
      {items.map((t, i) => (
        <span key={i} style={{ fontSize:'12px', fontWeight:600, padding:'3px 10px', borderRadius:'6px',
          background:'rgba(255,255,255,.05)', color: color || '#94a3b8',
          border:'1px solid rgba(255,255,255,.08)',
          fontFamily: mono ? "'JetBrains Mono', monospace" : 'inherit' }}>{t}</span>
      ))}
    </div>
  );
}

/* ── Create modal ────────────────────────────────────────────────────────── */
function CreateModal({ onClose, onCreated }) {
  const [form, setForm] = useState({ title:'', summary:'', severity:'MEDIUM', type:'incident', status:'open', source:'' });
  const [saving, setSaving] = useState(false);
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));

  async function submit(e) {
    e.preventDefault();
    if (!form.title) return;
    setSaving(true);
    try {
      const r = await fetch('/api/incidents', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(form) });
      if (r.ok) { onCreated?.(); onClose(); }
    } finally { setSaving(false); }
  }

  return (
    <div style={{ position:'fixed', inset:0, zIndex:50, display:'flex', alignItems:'center', justifyContent:'center',
      background:'rgba(0,0,0,.7)', backdropFilter:'blur(6px)' }} onClick={onClose}>
      <form onSubmit={submit} style={{ background:'#0c1526', border:'1px solid rgba(255,255,255,.12)',
        borderRadius:'14px', padding:'26px 28px', width:'520px', maxWidth:'95vw',
        boxShadow:'0 25px 50px rgba(0,0,0,.6)' }} onClick={e => e.stopPropagation()}>
        <div style={{ fontSize:'17px', fontWeight:800, color:'#f1f5f9', marginBottom:'20px' }}>New Incident</div>
        {[
          { label:'Title *', key:'title', type:'text', full:true },
          { label:'Summary', key:'summary', type:'textarea', full:true },
          { label:'Source', key:'source', type:'text' },
        ].map(({ label, key, type, full }) => (
          <div key={key} style={{ marginBottom:'14px' }}>
            <label style={{ fontSize:'11px', fontWeight:700, color:'#64748b', textTransform:'uppercase', letterSpacing:'.08em', display:'block', marginBottom:'5px' }}>{label}</label>
            {type === 'textarea'
              ? <textarea value={form[key]} onChange={e => set(key, e.target.value)} rows={3}
                  style={{ width:'100%', background:'rgba(255,255,255,.05)', border:'1px solid rgba(255,255,255,.1)', borderRadius:'8px', padding:'8px 10px', color:'#e2e8f0', fontSize:'13px', resize:'vertical', boxSizing:'border-box' }} />
              : <input value={form[key]} onChange={e => set(key, e.target.value)} type="text"
                  style={{ width: full ? '100%' : '50%', background:'rgba(255,255,255,.05)', border:'1px solid rgba(255,255,255,.1)', borderRadius:'8px', padding:'8px 10px', color:'#e2e8f0', fontSize:'13px', boxSizing:'border-box' }} />
            }
          </div>
        ))}
        <div style={{ display:'flex', gap:'12px', marginBottom:'14px' }}>
          {[['severity','Severity',['CRITICAL','HIGH','MEDIUM','LOW']],['type','Type',['incident','breach','alert','vulnerability']],['status','Status',['open','investigating']]].map(([key,label,opts]) => (
            <div key={key} style={{ flex:1 }}>
              <label style={{ fontSize:'11px', fontWeight:700, color:'#64748b', textTransform:'uppercase', letterSpacing:'.08em', display:'block', marginBottom:'5px' }}>{label}</label>
              <select value={form[key]} onChange={e => set(key, e.target.value)}
                style={{ width:'100%', background:'#0f1829', border:'1px solid rgba(255,255,255,.1)', borderRadius:'8px', padding:'8px 10px', color:'#94a3b8', fontSize:'13px' }}>
                {opts.map(o => <option key={o} value={o}>{o}</option>)}
              </select>
            </div>
          ))}
        </div>
        <div style={{ display:'flex', gap:'10px', justifyContent:'flex-end', marginTop:'20px' }}>
          <button type="button" onClick={onClose} style={{ padding:'8px 18px', background:'rgba(255,255,255,.06)', border:'1px solid rgba(255,255,255,.1)', borderRadius:'8px', color:'#64748b', fontSize:'13px', cursor:'pointer' }}>Cancel</button>
          <button type="submit" disabled={saving || !form.title} style={{ padding:'8px 18px', background:'rgba(99,102,241,.8)', border:'none', borderRadius:'8px', color:'#fff', fontSize:'13px', fontWeight:700, cursor:'pointer', opacity: (!form.title || saving) ? .5 : 1 }}>
            {saving ? 'Creating…' : 'Create Incident'}
          </button>
        </div>
      </form>
    </div>
  );
}

/* ── Main page ───────────────────────────────────────────────────────────── */
export default function Incidents() {
  const [selected, setSelected] = useState(null);
  const [creating, setCreating] = useState(false);
  const [filter, setFilter] = useState({ sev: '', status: '' });
  const [refresh, setRefresh] = useState(0);

  const qs = new URLSearchParams();
  if (filter.sev)    qs.set('severity', filter.sev);
  if (filter.status) qs.set('status', filter.status);
  const { data, loading, error } = useApi(`/api/incidents?${qs}`, [refresh]);
  const incidents = data?.data || [];
  const stats     = data?.stats || {};

  const fmtDate = d => d ? new Date(d).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) : '—';

  return (
    <div style={{ padding: '24px' }}>
      {/* Header */}
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:'20px', flexWrap:'wrap', gap:'12px' }}>
        <div>
          <h1 style={{ margin:0, fontSize:'22px', fontWeight:800, color:'#f1f5f9' }}>🚨 Incidents</h1>
          <div style={{ fontSize:'13px', color:'#64748b', marginTop:'4px' }}>Security incidents, breaches, and alerts</div>
        </div>
        <button onClick={() => setCreating(true)} style={{ padding:'9px 18px', background:'rgba(99,102,241,.8)', border:'none', borderRadius:'9px', color:'#fff', fontSize:'13px', fontWeight:700, cursor:'pointer' }}>
          + New Incident
        </button>
      </div>

      {/* Stats bar */}
      <div style={{ display:'flex', gap:'12px', marginBottom:'20px', flexWrap:'wrap' }}>
        {[
          { label:'Total', value: stats.total ?? '—', color:'#60a5fa' },
          { label:'Open', value: stats.open ?? '—', color:'#f87171' },
          { label:'Critical', value: stats.critical ?? '—', color:'#fca5a5' },
          { label:'High', value: stats.high ?? '—', color:'#fcd34d' },
          { label:'Resolved', value: stats.resolved ?? '—', color:'#6ee7b7' },
        ].map(k => (
          <div key={k.label} style={{ textAlign:'center', padding:'10px 20px', background:'rgba(255,255,255,.04)', borderRadius:'10px', border:'1px solid rgba(255,255,255,.07)', minWidth:'80px' }}>
            <div style={{ fontSize:'22px', fontWeight:800, color:k.color }}>{k.value}</div>
            <div style={{ fontSize:'10px', color:'#475569', textTransform:'uppercase', letterSpacing:'.08em', marginTop:'2px' }}>{k.label}</div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div style={{ display:'flex', gap:'10px', marginBottom:'16px', flexWrap:'wrap' }}>
        {[['sev','All Severities',['','CRITICAL','HIGH','MEDIUM','LOW']],['status','All Statuses',['','open','investigating','resolved','closed']]].map(([key,placeholder,opts]) => (
          <select key={key} value={filter[key]} onChange={e => setFilter(f => ({...f,[key]:e.target.value}))}
            style={{ background:'#0c1526', border:'1px solid rgba(255,255,255,.1)', borderRadius:'8px', padding:'7px 12px', color:'#94a3b8', fontSize:'13px' }}>
            {opts.map(o => <option key={o} value={o}>{o || placeholder}</option>)}
          </select>
        ))}
      </div>

      {/* Table */}
      {error && <div style={{ color:'#f87171', marginBottom:'12px' }}>⚠ {error}</div>}
      <div style={{ background:'rgba(255,255,255,.03)', borderRadius:'12px', border:'1px solid rgba(255,255,255,.07)', overflow:'hidden' }}>
        <table className="table-cards" style={{ width:'100%', borderCollapse:'collapse' }}>
          <thead>
            <tr style={{ background:'rgba(0,0,0,.3)' }}>
              {['Severity','Title','Type','Status','Occurred','Actors / CVEs'].map(h => (
                <th key={h} style={{ padding:'10px 14px', textAlign:'left', fontSize:'10px', fontWeight:800, color:'#475569', textTransform:'uppercase', letterSpacing:'.08em', borderBottom:'1px solid rgba(255,255,255,.07)', whiteSpace:'nowrap' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {loading && <tr><td colSpan={6} style={{ padding:'24px', textAlign:'center', color:'#475569' }}>Loading…</td></tr>}
            {!loading && incidents.length === 0 && <tr><td colSpan={6} style={{ padding:'24px', textAlign:'center', color:'#334155' }}>No incidents found.</td></tr>}
            {incidents.map(inc => (
              <tr key={inc.id} onClick={() => setSelected(inc)}
                style={{ cursor:'pointer', borderBottom:'1px solid rgba(255,255,255,.04)', transition:'background .1s' }}
                onMouseEnter={e => e.currentTarget.style.background='rgba(255,255,255,.03)'}
                onMouseLeave={e => e.currentTarget.style.background=''}>
                <td data-label="Severity" style={{ padding:'11px 14px' }}><Badge val={inc.severity} map={SEV_COLORS} /></td>
                <td data-label="Title" style={{ padding:'11px 14px', color:'#e2e8f0', fontSize:'13px', fontWeight:600, maxWidth:'260px', overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{inc.title}</td>
                <td data-label="Type" style={{ padding:'11px 14px', color:'#64748b', fontSize:'12px' }}>{inc.type || '—'}</td>
                <td data-label="Status" style={{ padding:'11px 14px' }}><Badge val={inc.status || 'open'} map={STATUS_COLORS} /></td>
                <td data-label="Occurred" style={{ padding:'11px 14px', color:'#64748b', fontSize:'12px', whiteSpace:'nowrap' }}>{fmtDate(inc.occurred_at)}</td>
                <td data-label="Actors / CVEs" style={{ padding:'11px 14px' }}>
                  <div style={{ display:'flex', gap:'4px', flexWrap:'wrap' }}>
                    {(inc.actors || []).slice(0,2).map(a => <span key={a} style={{ fontSize:'10px', padding:'1px 6px', borderRadius:'4px', background:'rgba(192,132,252,.12)', color:'#c084fc' }}>{a}</span>)}
                    {(inc.cves || []).slice(0,2).map(c => <span key={c} style={{ fontSize:'10px', padding:'1px 6px', borderRadius:'4px', background:'rgba(239,68,68,.1)', color:'#f87171', fontFamily:'monospace' }}>{c}</span>)}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && <IncidentModal incident={selected} onClose={() => setSelected(null)} onUpdated={() => { setRefresh(r => r+1); setSelected(null); }} />}
      {creating && <CreateModal onClose={() => setCreating(false)} onCreated={() => setRefresh(r => r+1)} />}
    </div>
  );
}
