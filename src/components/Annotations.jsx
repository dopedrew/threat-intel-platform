import React, { useEffect, useState } from 'react';

const BASE = import.meta.env.VITE_API_BASE || '';

function fmtDate(x) { return x ? new Date(x).toLocaleString() : '—'; }

const TAG_COLORS = {
  'verified':       'var(--severity-low)',
  'patched':        'var(--severity-low)',
  'false-positive': 'var(--text-muted)',
  'dismissed':      'var(--text-muted)',
  'urgent':         'var(--severity-critical)',
  'in-progress':    'var(--severity-medium)',
  'investigating':  'var(--severity-medium)',
};
const SUGGESTED_TAGS = ['verified', 'patched', 'urgent', 'investigating', 'in-progress', 'false-positive', 'dismissed'];

/**
 * Tags + notes panel for any entity. Reads its API token from localStorage
 * (set on the Hunts page); falls back to read-only if absent.
 *
 * Props: kind ('cve'|'actor'|'asset'|'ioc'), id (string)
 */
export default function Annotations({ kind, id }) {
  const [tags, setTags] = useState([]);
  const [notes, setNotes] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [tagInput, setTagInput] = useState('');
  const [noteInput, setNoteInput] = useState('');
  const token = typeof window !== 'undefined' ? localStorage.getItem('cti_api_token') : null;

  async function load() {
    setLoading(true); setError(null);
    try {
      const r = await fetch(`${BASE}/api/entities/${kind}/${encodeURIComponent(id)}/annotations`);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      setTags(d.tags || []);
      setNotes(d.notes || []);
    } catch (e) { setError(e.message); }
    finally    { setLoading(false); }
  }
  useEffect(() => { if (kind && id) load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [kind, id]);

  async function authedFetch(path, init = {}) {
    if (!token) throw new Error('API token required (set on /hunts page)');
    const r = await fetch(`${BASE}${path}`, {
      ...init,
      headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json', ...(init.headers || {}) },
    });
    if (!r.ok) {
      const txt = await r.text();
      throw new Error(`HTTP ${r.status} — ${txt.slice(0, 160)}`);
    }
    return r.json();
  }

  async function addTag(t) {
    const tag = (t || tagInput).trim();
    if (!tag) return;
    try {
      await authedFetch(`/api/entities/${kind}/${encodeURIComponent(id)}/tags`,
                        { method: 'POST', body: JSON.stringify({ tag }) });
      setTagInput('');
      load();
    } catch (e) { alert(e.message); }
  }
  async function removeTag(tag) {
    try {
      await authedFetch(`/api/entities/${kind}/${encodeURIComponent(id)}/tags/${encodeURIComponent(tag)}`,
                        { method: 'DELETE' });
      load();
    } catch (e) { alert(e.message); }
  }
  async function addNote() {
    const note = noteInput.trim();
    if (!note) return;
    try {
      await authedFetch(`/api/entities/${kind}/${encodeURIComponent(id)}/notes`,
                        { method: 'POST', body: JSON.stringify({ note }) });
      setNoteInput('');
      load();
    } catch (e) { alert(e.message); }
  }
  async function removeNote(noteId) {
    try {
      await authedFetch(`/api/entities/${kind}/${encodeURIComponent(id)}/notes/${noteId}`,
                        { method: 'DELETE' });
      load();
    } catch (e) { alert(e.message); }
  }

  return (
    <div className="card" style={{ margin: '0 0 16px 0' }}>
      <div className="card-header">
        <span className="card-title">📝 Annotations</span>
        {!token && <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>read-only · set token on Hunts page to edit</span>}
      </div>
      <div style={{ padding: 14 }}>
        {error && <div className="error-box" style={{ marginBottom: 8 }}>⚠ {error}</div>}
        {loading ? (
          <div className="muted" style={{ fontSize: 12 }}>Loading…</div>
        ) : (
          <>
            <div style={{ marginBottom: 12 }}>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>Tags</div>
              <div style={{ marginBottom: 6 }}>
                {tags.length === 0 && <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>no tags</span>}
                {tags.map(t => (
                  <span key={t.id} className="badge" title={`by ${t.added_by} on ${fmtDate(t.added_at)}`} style={{
                    fontSize: 11, marginRight: 5, display: 'inline-block', padding: '3px 7px', borderRadius: 4,
                    background: (TAG_COLORS[t.tag] || 'var(--accent-blue)') + '22',
                    color: TAG_COLORS[t.tag] || 'var(--accent-blue)',
                    border: '1px solid ' + (TAG_COLORS[t.tag] || 'var(--accent-blue)') + '44',
                  }}>
                    {t.tag}
                    {token && (
                      <button onClick={() => removeTag(t.tag)}
                              style={{ marginLeft: 4, background: 'none', border: 'none', cursor: 'pointer',
                                       color: 'inherit', opacity: 0.6, fontSize: 11 }}>×</button>
                    )}
                  </span>
                ))}
              </div>
              {token && (
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input value={tagInput} onChange={e => setTagInput(e.target.value)}
                         onKeyDown={e => e.key === 'Enter' && addTag()}
                         placeholder="add tag…" style={{ padding: 4, fontSize: 12, width: 160 }} />
                  <button className="btn" onClick={() => addTag()} style={{ fontSize: 11, padding: '3px 10px' }}>+</button>
                  <span style={{ fontSize: 10, color: 'var(--text-muted)' }}>quick:</span>
                  {SUGGESTED_TAGS.filter(t => !tags.some(x => x.tag === t)).slice(0, 5).map(t => (
                    <button key={t} className="btn" onClick={() => addTag(t)}
                            style={{ fontSize: 10, padding: '2px 6px', background: 'transparent' }}>+ {t}</button>
                  ))}
                </div>
              )}
            </div>

            <div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>Notes</div>
              {notes.length === 0 && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>no notes</div>}
              {notes.map(n => (
                <div key={n.id} style={{
                  fontSize: 12, padding: '8px 10px', marginBottom: 6,
                  background: 'var(--bg-secondary)', borderRadius: 4,
                  display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start',
                }}>
                  <div>
                    <div style={{ whiteSpace: 'pre-wrap' }}>{n.note}</div>
                    <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4 }}>
                      {n.added_by || 'unknown'} · {fmtDate(n.added_at)}
                    </div>
                  </div>
                  {token && (
                    <button onClick={() => removeNote(n.id)}
                            style={{ background: 'none', border: 'none', cursor: 'pointer',
                                     color: 'var(--text-muted)', fontSize: 12 }}>×</button>
                  )}
                </div>
              ))}
              {token && (
                <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
                  <textarea value={noteInput} onChange={e => setNoteInput(e.target.value)}
                            placeholder="add note…" rows={2}
                            style={{ flex: 1, padding: 6, fontSize: 12, resize: 'vertical' }} />
                  <button className="btn" onClick={addNote} style={{ fontSize: 11 }}>Add</button>
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
