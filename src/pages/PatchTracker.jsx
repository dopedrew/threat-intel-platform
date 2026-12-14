import React, { useState, useEffect, useCallback } from 'react';
import { SeverityBadge, KevBadge } from '../components/Badges';

const API = '/api/patch';
const STATUSES = ['open','in_progress','patched','accepted_risk','wont_fix'];
const STATUS_LABELS = { open:'Open', in_progress:'In Progress', patched:'Patched', accepted_risk:'Accepted Risk', wont_fix:"Won't Fix" };
const STATUS_COLORS = { open:'#f87171', in_progress:'#fbbf24', patched:'#10b981', accepted_risk:'#6366f1', wont_fix:'#94a3b8' };
const PRIORITIES = ['critical','high','medium','low'];
const PRIORITY_COLORS = { critical:'#e84040', high:'#ff7043', medium:'#ffb300', low:'#66bb6a' };

/* ── Patch guidance generator ─────────────────────────────────────────────── */
function generatePatchGuidance(vuln) {
  if (!vuln) return [];
  const steps = [];
  const v = vuln.vendor?.toLowerCase() || '';
  const p = vuln.product?.toLowerCase() || '';
  const desc = (vuln.description || '').toLowerCase();

  // Vendor-specific guidance
  if (v.includes('microsoft') || p.includes('windows') || p.includes('office') || p.includes('azure')) {
    steps.push({ icon:'🪟', title:'Apply Microsoft Security Update', body:'Check Windows Update or Microsoft Update Catalog. Search by CVE ID to download the specific patch. For enterprise environments, use WSUS or Intune to deploy.' });
    steps.push({ icon:'🔗', title:'Microsoft Security Response Center', body:`Visit https://msrc.microsoft.com/update-guide/vulnerability/${vuln.cve_id} for the official advisory and patch download links.` });
  } else if (v.includes('cisco') || p.includes('cisco')) {
    steps.push({ icon:'🌐', title:'Apply Cisco Security Advisory Patch', body:'Download the fixed software release from Cisco\'s Software Center. Check the advisory for the minimum fixed release for your product version.' });
    steps.push({ icon:'🔗', title:'Cisco Security Advisory', body:'Visit https://sec.cloudapps.cisco.com/security/center/publicationListing.x and search by CVE ID.' });
  } else if (v.includes('apache') || p.includes('apache')) {
    steps.push({ icon:'🪶', title:'Upgrade Apache Software', body:`Upgrade to the patched version listed in the official advisory. Download from https://httpd.apache.org/download.cgi or use your package manager (apt/yum/dnf).` });
  } else if (v.includes('linux') || v.includes('kernel') || p.includes('kernel')) {
    steps.push({ icon:'🐧', title:'Apply Kernel / OS Patch', body:'Run: sudo apt update && sudo apt upgrade (Debian/Ubuntu) or sudo yum update (RHEL/CentOS) or sudo dnf upgrade (Fedora). Reboot after kernel updates.' });
  } else if (v.includes('vmware') || p.includes('vmware') || p.includes('vcenter') || p.includes('esxi')) {
    steps.push({ icon:'☁️', title:'Apply VMware Patch', body:'Download patches from https://customerconnect.vmware.com/patch. Follow the VMSA advisory for your specific product version. Apply patches via vSphere Update Manager or esxcli.' });
  } else if (v.includes('fortinet') || p.includes('fortios') || p.includes('fortigate')) {
    steps.push({ icon:'🛡', title:'Apply FortiOS Upgrade', body:'Upgrade to the minimum fixed release per the advisory. Download from https://support.fortinet.com. Consider applying workarounds (disable SSLVPN/admin interface) if immediate patching is not possible.' });
  } else {
    steps.push({ icon:'📦', title:'Apply Vendor Patch', body:`Check the vendor's official security advisory for ${vuln.vendor || 'this product'} to get the patched version. Download and apply the update following vendor documentation.` });
  }

  // Exploit / KEV guidance
  if (vuln.kev || vuln.exploited) {
    steps.push({ icon:'🚨', title:'URGENT — Active Exploitation Detected', body:'This vulnerability is actively exploited in the wild (CISA KEV). Treat as P0/Critical. Patch immediately or apply compensating controls within 24–48 hours. Isolate affected systems if patching is not immediately possible.' });
    steps.push({ icon:'🔍', title:'Hunt for Indicators of Compromise', body:'Run threat hunting queries in your SIEM (Microsoft Sentinel / Splunk) to check for exploitation attempts before and after patching. Look for anomalous network connections, process execution, and lateral movement associated with this CVE.' });
  }

  // Vulnerability type guidance
  if (desc.includes('rce') || desc.includes('remote code execution') || desc.includes('arbitrary code')) {
    steps.push({ icon:'🔒', title:'Network Segmentation / Firewall Rule', body:'As an immediate compensating control, restrict network access to the affected service via firewall rules or ACLs. Block inbound connections from untrusted networks until the patch is applied.' });
  }
  if (desc.includes('privilege escalation') || desc.includes('local privilege')) {
    steps.push({ icon:'👤', title:'Least Privilege Review', body:'Audit local user accounts and remove unnecessary admin/root privileges. Apply the principle of least privilege. Monitor for privilege escalation attempts in your EDR and SIEM.' });
  }
  if (desc.includes('sql') || desc.includes('injection')) {
    steps.push({ icon:'🗄', title:'WAF / Input Validation', body:'Enable WAF rules targeting SQL injection. Validate and sanitize all user inputs. Review and update application-level input validation as a secondary control.' });
  }
  if (desc.includes('authentication') || desc.includes('auth bypass') || desc.includes('unauthenticated')) {
    steps.push({ icon:'🔑', title:'Authentication Hardening', body:'Enable MFA on all affected services. Review authentication logs for unauthorized access attempts. Consider disabling the affected service externally until patched.' });
  }

  // General steps
  steps.push({ icon:'✅', title:'Verify & Validate Patch', body:'After applying the patch, verify the fix by checking the installed version matches the patched release. Run a vulnerability scan (Qualys/Nessus) targeting the affected system to confirm remediation.' });
  steps.push({ icon:'📝', title:'Document & Update Patch Tracker', body:'Update the patch status to "Patched" in the tracker, note the remediation date, patched version, and any compensating controls applied. File a change record in ServiceNow/Remedy.' });

  return steps;
}

/* ── CVE Detail Panel ─────────────────────────────────────────────────────── */
function CveDetailPanel({ cve, onTrack, alreadyTracked }) {
  const [expanded, setExpanded] = React.useState(false);
  const guidance = generatePatchGuidance(cve);

  const cvssColor = cve.cvss_score >= 9 ? '#e84040' : cve.cvss_score >= 7 ? '#ff7043' : cve.cvss_score >= 4 ? '#ffb300' : '#66bb6a';

  return (
    <div style={{ background:'var(--bg-card)', border:'1px solid var(--border)', borderRadius:12, overflow:'hidden', marginBottom:20 }}>
      {/* Header */}
      <div style={{ padding:'16px 20px', borderBottom:'1px solid var(--border)', display:'flex', alignItems:'center', gap:16, flexWrap:'wrap' }}>
        <div>
          <div style={{ fontFamily:'monospace', fontSize:18, fontWeight:700, color:'var(--accent-blue)' }}>{cve.cve_id}</div>
          <div style={{ fontSize:12, color:'var(--text-muted)', marginTop:2 }}>{cve.vendor || '—'} · {cve.product || '—'}</div>
        </div>
        <div style={{ display:'flex', gap:10, alignItems:'center', flexWrap:'wrap', marginLeft:'auto' }}>
          {cve.kev && <span style={{ background:'#e8404022', border:'1px solid #e8404088', color:'#e84040', borderRadius:6, padding:'4px 12px', fontSize:12, fontWeight:700 }}>🔥 CISA KEV</span>}
          <SeverityBadge severity={cve.severity} />
          {cve.cvss_score != null && (
            <div style={{ textAlign:'center' }}>
              <div style={{ fontSize:22, fontWeight:800, color:cvssColor, lineHeight:1 }}>{Number(cve.cvss_score).toFixed(1)}</div>
              <div style={{ fontSize:9, color:'var(--text-muted)', textTransform:'uppercase', letterSpacing:'.06em' }}>CVSS</div>
            </div>
          )}
          {alreadyTracked ? (
            <span style={{ background:'#10b98122', border:'1px solid #10b98144', color:'#10b981', borderRadius:8, padding:'7px 14px', fontSize:12, fontWeight:600 }}>✓ Already Tracked</span>
          ) : (
            <button onClick={onTrack} style={{ background:'#6366f1', border:'none', borderRadius:8, padding:'8px 16px', color:'#fff', fontWeight:600, cursor:'pointer', fontSize:13 }}>
              + Track This CVE
            </button>
          )}
        </div>
      </div>

      {/* Description */}
      <div style={{ padding:'14px 20px', borderBottom:'1px solid var(--border)' }}>
        <div style={{ fontSize:11, color:'var(--text-muted)', textTransform:'uppercase', letterSpacing:'.08em', marginBottom:6 }}>Description</div>
        <div style={{ fontSize:13, color:'var(--text-primary)', lineHeight:1.6 }}>
          {expanded || (cve.description || '').length <= 300
            ? cve.description || 'No description available.'
            : <>{cve.description.slice(0, 300)}… <button onClick={() => setExpanded(true)} style={{ background:'none', border:'none', color:'var(--accent-blue)', cursor:'pointer', fontSize:12, padding:0 }}>Show more</button></>
          }
        </div>
      </div>

      {/* Meta row */}
      <div style={{ padding:'12px 20px', borderBottom:'1px solid var(--border)', display:'flex', gap:32, flexWrap:'wrap' }}>
        {[
          { label:'Published', val: cve.published_at ? new Date(cve.published_at).toLocaleDateString() : '—' },
          { label:'Added to KEV', val: cve.added_to_kev ? new Date(cve.added_to_kev).toLocaleDateString() : '—' },
          { label:'Source', val: cve.source || '—' },
          { label:'Exploited', val: cve.exploited ? '✅ Yes' : '—' },
        ].map(({ label, val }) => (
          <div key={label}>
            <div style={{ fontSize:10, color:'var(--text-muted)', textTransform:'uppercase', letterSpacing:'.07em', marginBottom:3 }}>{label}</div>
            <div style={{ fontSize:13, color:'var(--text-primary)', fontWeight:500 }}>{val}</div>
          </div>
        ))}
      </div>

      {/* Patch Guidance */}
      <div style={{ padding:'16px 20px' }}>
        <div style={{ fontSize:12, fontWeight:700, color:'var(--text-primary)', textTransform:'uppercase', letterSpacing:'.1em', marginBottom:14 }}>
          🛠 Patch Guidance
        </div>
        <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
          {guidance.map((step, i) => (
            <div key={i} style={{ background:'var(--bg-secondary)', border:'1px solid var(--border)', borderRadius:8, padding:'12px 16px', display:'flex', gap:12 }}>
              <span style={{ fontSize:18, flexShrink:0 }}>{step.icon}</span>
              <div>
                <div style={{ fontSize:13, fontWeight:600, color:'var(--text-primary)', marginBottom:4 }}>{step.title}</div>
                <div style={{ fontSize:12, color:'var(--text-secondary)', lineHeight:1.6 }}>{step.body}</div>
              </div>
            </div>
          ))}
        </div>

        {/* NVD Link */}
        <div style={{ marginTop:12, display:'flex', gap:12, flexWrap:'wrap' }}>
          <a href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`} target="_blank" rel="noopener noreferrer"
            style={{ fontSize:12, color:'var(--accent-blue)', display:'inline-flex', alignItems:'center', gap:5 }}>
            🔗 NVD Detail Page
          </a>
          <a href={`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${cve.cve_id}`} target="_blank" rel="noopener noreferrer"
            style={{ fontSize:12, color:'var(--accent-blue)', display:'inline-flex', alignItems:'center', gap:5 }}>
            🔗 CISA KEV Catalog
          </a>
          <a href={`https://www.google.com/search?q=${cve.cve_id}+patch+remediation`} target="_blank" rel="noopener noreferrer"
            style={{ fontSize:12, color:'var(--accent-blue)', display:'inline-flex', alignItems:'center', gap:5 }}>
            🔗 Search for POCs / Writeups
          </a>
        </div>
      </div>
    </div>
  );
}

/* ── Stat card ────────────────────────────────────────────────────────────── */
function StatCard({ label, value, color }) {
  return (
    <div style={{ background:'rgba(255,255,255,.04)', border:'1px solid rgba(255,255,255,.08)', borderRadius:12, padding:'14px 20px', minWidth:100, textAlign:'center', borderLeft: color ? `3px solid ${color}` : undefined }}>
      <div style={{ fontSize:26, fontWeight:700, color: color || '#f8fafc' }}>{value}</div>
      <div style={{ fontSize:11, color:'#94a3b8', textTransform:'uppercase', letterSpacing:'.08em', marginTop:2 }}>{label}</div>
    </div>
  );
}

/* ── Main ─────────────────────────────────────────────────────────────────── */
export default function PatchTracker() {
  const [items, setItems]           = useState([]);
  const [stats, setStats]           = useState({});
  const [filterStatus, setFilter]   = useState('');
  const [search, setSearch]         = useState('');
  const [showAdd, setShowAdd]       = useState(false);
  const [form, setForm]             = useState({ cve_id:'', status:'open', priority:'medium', notes:'' });
  const [saving, setSaving]         = useState(null);
  const [error, setError]           = useState('');

  // CVE search state
  const [cveQuery, setCveQuery]     = useState('');
  const [cveResult, setCveResult]   = useState(null);
  const [cveLoading, setCveLoading] = useState(false);
  const [cveError, setCveError]     = useState('');

  const load = useCallback(async () => {
    const url = filterStatus ? `${API}?status=${filterStatus}` : API;
    const [its, sts] = await Promise.all([
      fetch(url).then(r => r.json()),
      fetch(`${API}/stats`).then(r => r.json()),
    ]);
    setItems(Array.isArray(its) ? its : []);
    setStats(sts);
  }, [filterStatus]);

  useEffect(() => { load(); }, [load]);

  /* CVE lookup */
  const lookupCve = async () => {
    const q = cveQuery.trim().toUpperCase();
    if (!q) return;
    if (!q.startsWith('CVE-')) { setCveError('Enter a valid CVE ID (e.g. CVE-2024-1234)'); return; }
    setCveError('');
    setCveLoading(true);
    setCveResult(null);
    try {
      const res = await fetch(`/api/vulns/${q}`);
      if (res.status === 404) { setCveError(`${q} not found in the local database.`); setCveLoading(false); return; }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setCveResult(data);
    } catch(e) {
      setCveError(e.message);
    } finally {
      setCveLoading(false);
    }
  };

  const handleCveKey = (e) => { if (e.key === 'Enter') lookupCve(); };

  /* Track the looked-up CVE */
  const trackCve = async () => {
    if (!cveResult) return;
    const priority = cveResult.cvss_score >= 9 ? 'critical' : cveResult.cvss_score >= 7 ? 'high' : cveResult.cvss_score >= 4 ? 'medium' : 'low';
    await fetch(API, {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ cve_id: cveResult.cve_id, status:'open', priority, notes:'' }),
    });
    load();
  };

  const addEntry = async () => {
    if (!form.cve_id.trim()) { setError('CVE ID required'); return; }
    setError('');
    await fetch(API, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(form) });
    setShowAdd(false);
    setForm({ cve_id:'', status:'open', priority:'medium', notes:'' });
    load();
  };

  const updateField = async (id, field, value) => {
    setSaving(id);
    await fetch(`${API}/${id}`, { method:'PUT', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ [field]: value }) });
    setSaving(null);
    load();
  };

  const remove = async (id) => {
    if (!confirm('Remove this entry?')) return;
    await fetch(`${API}/${id}`, { method:'DELETE' });
    load();
  };

  const filtered = items.filter(i => {
    if (!search) return true;
    const s = search.toLowerCase();
    return (i.cve_id||'').toLowerCase().includes(s) || (i.product||'').toLowerCase().includes(s) || (i.vendor||'').toLowerCase().includes(s);
  });

  const alreadyTracked = cveResult && items.some(i => i.cve_id === cveResult.cve_id);

  return (
    <div style={{ padding:'24px', maxWidth:1400, margin:'0 auto' }}>
      {/* Header */}
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:20 }}>
        <div>
          <h1 style={{ margin:0, fontSize:22 }}>🩹 Patch Tracker</h1>
          <div style={{ fontSize:13, color:'var(--text-muted)', marginTop:3 }}>Track CVE remediation status across your environment</div>
        </div>
        <button onClick={() => setShowAdd(true)} style={{ background:'#6366f1', color:'#fff', border:'none', borderRadius:8, padding:'9px 18px', cursor:'pointer', fontWeight:600, fontSize:13 }}>+ Add CVE</button>
      </div>

      {/* CVE Search */}
      <div style={{ background:'var(--bg-card)', border:'1px solid var(--border)', borderRadius:12, padding:'16px 20px', marginBottom:24 }}>
        <div style={{ fontSize:13, fontWeight:600, color:'var(--text-primary)', marginBottom:10 }}>🔍 CVE Lookup &amp; Patch Guidance</div>
        <div style={{ display:'flex', gap:10 }}>
          <input
            value={cveQuery}
            onChange={e => { setCveQuery(e.target.value); setCveError(''); }}
            onKeyDown={handleCveKey}
            placeholder="Enter CVE ID — e.g. CVE-2024-21413"
            style={{ flex:1, background:'var(--bg-secondary)', border:'1px solid var(--border)', borderRadius:8, padding:'9px 14px', color:'var(--text-primary)', fontSize:13, outline:'none', fontFamily:'monospace' }}
          />
          <button onClick={lookupCve} disabled={cveLoading} style={{ background:'var(--accent-blue)', border:'none', borderRadius:8, padding:'9px 20px', color:'#fff', fontWeight:600, cursor:'pointer', fontSize:13, opacity: cveLoading ? .6 : 1 }}>
            {cveLoading ? 'Searching…' : 'Search'}
          </button>
          {cveResult && <button onClick={() => { setCveResult(null); setCveQuery(''); }} style={{ background:'rgba(255,255,255,.06)', border:'1px solid var(--border)', borderRadius:8, padding:'9px 14px', color:'var(--text-muted)', cursor:'pointer', fontSize:13 }}>✕ Clear</button>}
        </div>
        {cveError && <div style={{ color:'#f87171', fontSize:12, marginTop:8 }}>⚠ {cveError}</div>}
        <div style={{ fontSize:11, color:'var(--text-muted)', marginTop:6 }}>Search the local CTI database for CVE details, CVSS scores, and tailored patch guidance.</div>
      </div>

      {/* CVE Detail Result */}
      {cveResult && (
        <CveDetailPanel cve={cveResult} onTrack={trackCve} alreadyTracked={alreadyTracked} />
      )}

      {/* Stats bar */}
      <div style={{ display:'flex', gap:12, flexWrap:'wrap', marginBottom:20 }}>
        <StatCard label="Open"       value={stats.open||0}          color="#f87171" />
        <StatCard label="In Progress" value={stats.in_progress||0}  color="#fbbf24" />
        <StatCard label="Patched"    value={stats.patched||0}        color="#10b981" />
        <StatCard label="Accepted"   value={stats.accepted_risk||0}  color="#6366f1" />
        <StatCard label="Won't Fix"  value={stats.wont_fix||0}       color="#94a3b8" />
        <StatCard label="Total"      value={stats.total||0} />
      </div>

      {/* Filter bar */}
      <div style={{ display:'flex', gap:10, marginBottom:16, flexWrap:'wrap' }}>
        <input
          placeholder="Filter by CVE, vendor, product…"
          value={search} onChange={e => setSearch(e.target.value)}
          style={{ background:'rgba(255,255,255,.06)', border:'1px solid rgba(255,255,255,.12)', borderRadius:8, padding:'7px 12px', color:'#f8fafc', fontSize:13, minWidth:240, outline:'none' }}
        />
        <select value={filterStatus} onChange={e => setFilter(e.target.value)}
          style={{ background:'rgba(255,255,255,.06)', border:'1px solid rgba(255,255,255,.12)', borderRadius:8, padding:'7px 12px', color:'#f8fafc', fontSize:13, outline:'none' }}>
          <option value="">All Statuses</option>
          {STATUSES.map(s => <option key={s} value={s}>{STATUS_LABELS[s]}</option>)}
        </select>
        <button onClick={load} style={{ background:'rgba(255,255,255,.08)', border:'1px solid rgba(255,255,255,.12)', borderRadius:8, padding:'7px 12px', color:'#94a3b8', cursor:'pointer', fontSize:13 }}>↻</button>
      </div>

      {/* Table */}
      <div style={{ background:'rgba(255,255,255,.03)', border:'1px solid rgba(255,255,255,.08)', borderRadius:12, overflow:'auto' }}>
        <table className="table-cards" style={{ width:'100%', borderCollapse:'collapse', fontSize:13 }}>
          <thead>
            <tr style={{ borderBottom:'1px solid rgba(255,255,255,.08)' }}>
              {['CVE ID','CVSS','KEV','Vendor / Product','Status','Priority','Notes',''].map(h => (
                <th key={h} style={{ padding:'10px 14px', textAlign:'left', color:'#94a3b8', fontWeight:600, fontSize:11, textTransform:'uppercase', letterSpacing:'.07em', whiteSpace:'nowrap' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr><td colSpan={8} style={{ padding:'40px', textAlign:'center', color:'#94a3b8' }}>
                No entries yet. Use the CVE Lookup above to find a vulnerability and add it to your tracker.
              </td></tr>
            ) : filtered.map(item => (
              <tr key={item.id} style={{ borderBottom:'1px solid rgba(255,255,255,.05)', cursor:'pointer' }}
                onClick={() => { setCveQuery(item.cve_id); lookupCveById(item.cve_id, setCveResult, setCveLoading); window.scrollTo({top:0, behavior:'smooth'}); }}>
                <td data-label="CVE ID" style={{ padding:'10px 14px', fontFamily:'monospace', fontWeight:600, color:'#6366f1' }}>{item.cve_id}</td>
                <td data-label="CVSS" style={{ padding:'10px 14px', color: item.cvss_score >= 9 ? '#f87171' : item.cvss_score >= 7 ? '#fbbf24' : '#94a3b8' }}>
                  {item.cvss_score != null ? Number(item.cvss_score).toFixed(1) : '—'}
                </td>
                <td data-label="KEV" style={{ padding:'10px 14px' }}>
                  {item.kev ? <span style={{ background:'rgba(239,68,68,.15)', color:'#f87171', borderRadius:4, padding:'2px 7px', fontSize:11, fontWeight:700 }}>KEV</span> : '—'}
                </td>
                <td data-label="Vendor / Product" style={{ padding:'10px 14px', color:'#cbd5e1', fontSize:12 }}>
                  {[item.vendor, item.product].filter(Boolean).join(' / ') || '—'}
                </td>
                <td data-label="Status" style={{ padding:'10px 14px' }} onClick={e => e.stopPropagation()}>
                  <select value={item.status}
                    onChange={e => updateField(item.id, 'status', e.target.value)}
                    disabled={saving === item.id}
                    style={{ background:'rgba(255,255,255,.06)', border:`1px solid ${STATUS_COLORS[item.status]}44`, borderRadius:6, padding:'4px 8px', color: STATUS_COLORS[item.status], fontSize:12, cursor:'pointer' }}>
                    {STATUSES.map(s => <option key={s} value={s}>{STATUS_LABELS[s]}</option>)}
                  </select>
                </td>
                <td data-label="Priority" style={{ padding:'10px 14px' }} onClick={e => e.stopPropagation()}>
                  <select value={item.priority}
                    onChange={e => updateField(item.id, 'priority', e.target.value)}
                    disabled={saving === item.id}
                    style={{ background:'rgba(255,255,255,.06)', border:`1px solid ${PRIORITY_COLORS[item.priority] || '#94a3b8'}44`, borderRadius:6, padding:'4px 8px', color: PRIORITY_COLORS[item.priority] || '#94a3b8', fontSize:12, cursor:'pointer' }}>
                    {PRIORITIES.map(p => <option key={p} value={p}>{p}</option>)}
                  </select>
                </td>
                <td data-label="Notes" style={{ padding:'10px 14px', color:'#94a3b8', maxWidth:220 }} onClick={e => e.stopPropagation()}>
                  <input
                    defaultValue={item.notes || ''}
                    onBlur={e => e.target.value !== item.notes && updateField(item.id, 'notes', e.target.value)}
                    placeholder="Notes…"
                    style={{ background:'transparent', border:'none', color:'#94a3b8', fontSize:12, width:'100%', outline:'none' }}
                  />
                </td>
                <td data-label="" style={{ padding:'10px 14px' }} onClick={e => e.stopPropagation()}>
                  <button onClick={() => remove(item.id)} style={{ background:'rgba(239,68,68,.12)', border:'1px solid rgba(239,68,68,.25)', borderRadius:6, color:'#f87171', padding:'3px 8px', cursor:'pointer', fontSize:12 }}>✕</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Add Modal */}
      {showAdd && (
        <div style={{ position:'fixed', inset:0, background:'rgba(0,0,0,.75)', display:'flex', alignItems:'center', justifyContent:'center', zIndex:1000 }}>
          <div style={{ background:'#1e293b', border:'1px solid rgba(255,255,255,.12)', borderRadius:16, padding:28, minWidth:380, maxWidth:480 }}>
            <h2 style={{ margin:'0 0 20px', fontSize:17 }}>Add CVE to Tracker</h2>
            {error && <div style={{ color:'#f87171', fontSize:13, marginBottom:12 }}>{error}</div>}
            {[
              { label:'CVE ID', field:'cve_id', placeholder:'CVE-2024-12345' },
              { label:'Notes', field:'notes', placeholder:'Affected systems, context…' },
            ].map(({ label, field, placeholder }) => (
              <div key={field} style={{ marginBottom:14 }}>
                <div style={{ fontSize:12, color:'#94a3b8', marginBottom:5 }}>{label}</div>
                <input value={form[field]} onChange={e => setForm(f => ({ ...f, [field]: e.target.value }))}
                  placeholder={placeholder}
                  style={{ width:'100%', background:'rgba(255,255,255,.06)', border:'1px solid rgba(255,255,255,.12)', borderRadius:8, padding:'8px 12px', color:'#f8fafc', fontSize:13, boxSizing:'border-box', outline:'none' }} />
              </div>
            ))}
            <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:12, marginBottom:20 }}>
              {[
                { label:'Status', field:'status', opts: STATUSES.map(s => ({ val:s, label:STATUS_LABELS[s] })) },
                { label:'Priority', field:'priority', opts: PRIORITIES.map(p => ({ val:p, label:p })) },
              ].map(({ label, field, opts }) => (
                <div key={field}>
                  <div style={{ fontSize:12, color:'#94a3b8', marginBottom:5 }}>{label}</div>
                  <select value={form[field]} onChange={e => setForm(f => ({ ...f, [field]: e.target.value }))}
                    style={{ width:'100%', background:'rgba(255,255,255,.06)', border:'1px solid rgba(255,255,255,.12)', borderRadius:8, padding:'8px 10px', color:'#f8fafc', fontSize:13, outline:'none' }}>
                    {opts.map(o => <option key={o.val} value={o.val}>{o.label}</option>)}
                  </select>
                </div>
              ))}
            </div>
            <div style={{ display:'flex', gap:10, justifyContent:'flex-end' }}>
              <button onClick={() => { setShowAdd(false); setError(''); }} style={{ background:'rgba(255,255,255,.08)', border:'1px solid rgba(255,255,255,.12)', borderRadius:8, padding:'8px 16px', color:'#94a3b8', cursor:'pointer' }}>Cancel</button>
              <button onClick={addEntry} style={{ background:'#6366f1', border:'none', borderRadius:8, padding:'8px 16px', color:'#fff', fontWeight:600, cursor:'pointer' }}>Add</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* helper used by row click */
async function lookupCveById(cveId, setResult, setLoading) {
  setLoading(true);
  try {
    const res = await fetch(`/api/vulns/${cveId}`);
    if (res.ok) setResult(await res.json());
  } catch(_) {}
  setLoading(false);
}
