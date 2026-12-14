// src/components/RemediationPanel.jsx
//
// Drops a four-section "Remediation playbook" card onto the CVE detail page.
// Mirrors the read/write conventions used by Annotations.jsx — reads are
// public, edits gated by the same cti_api_token stored in localStorage.
//
// Drop-in usage in src/pages/VulnDetail.jsx:
//
//   import RemediationPanel from '../components/RemediationPanel';
//   ...
//   <RemediationPanel cveId={cveId} />
//
// The component handles its own data fetch — no extra wiring needed.

import React, { useEffect, useState, useCallback } from 'react';

const SECTIONS = [
  { key: 'patching_method',
    title: 'Patching method',
    icon: '🩹',
    hint: 'Vendor patch / version upgrade steps.' },
  { key: 'compensating_controls',
    title: 'Compensating controls',
    icon: '🛡',
    hint: 'Mitigations to apply while patching is in flight.' },
  { key: 'detection_method',
    title: 'Detection method',
    icon: '👁',
    hint: 'How to detect exploitation in your environment.' },
  { key: 'validation_method',
    title: 'Validation method',
    icon: '✅',
    hint: 'How to prove the fix actually closed the vuln.' },
];

const TOKEN_KEY = 'cti_api_token';

export default function RemediationPanel({ cveId }) {
  const [row, setRow] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState(null); // key being edited
  const [draft, setDraft] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      // peek first — cheap, no LLM cost.
      const peek = await fetch(`/api/vulns/${cveId}/remediation/peek`);
      const peeked = await peek.json();
      if (peeked && peeked.exists !== false) {
        setRow(peeked);
        setLoading(false);
        return;
      }
      // No row yet — request a generation pass.
      const res = await fetch(`/api/vulns/${cveId}/remediation`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setRow(await res.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [cveId]);

  useEffect(() => { load(); }, [load]);

  const regenerate = async () => {
    const token = localStorage.getItem(TOKEN_KEY);
    if (!token) {
      setError('Set your API token on the Hunts page to regenerate.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(
        `/api/vulns/${cveId}/remediation/regenerate`,
        { method: 'POST', headers: { authorization: `Bearer ${token}` } }
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setRow(await res.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const startEdit = (key) => {
    setEditing(key);
    setDraft(row?.[key] || '');
  };

  const saveEdit = async () => {
    const token = localStorage.getItem(TOKEN_KEY);
    if (!token) {
      setError('Set your API token on the Hunts page to edit.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/vulns/${cveId}/remediation`, {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ [editing]: draft }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setRow(await res.json());
      setEditing(null);
      setDraft('');
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const cancelEdit = () => { setEditing(null); setDraft(''); };

  if (loading) {
    return (
      <section className="remediation-panel">
        <h2>🛠 Remediation playbook</h2>
        <p className="muted">Generating playbook…</p>
      </section>
    );
  }

  return (
    <section className="remediation-panel">
      <div className="remediation-panel__header">
        <h2>🛠 Remediation playbook</h2>
        <div className="remediation-panel__meta">
          {row?.generated_by && (
            <span className="badge badge--muted">
              source: {row.generated_by}
              {row.model ? ` (${row.model})` : ''}
            </span>
          )}
          {row?.analyst_reviewed && (
            <span className="badge badge--ok">analyst reviewed</span>
          )}
          {row?.generated_at && (
            <span className="muted">
              updated {new Date(row.updated_at || row.generated_at)
                .toLocaleString()}
            </span>
          )}
          <button
            type="button"
            onClick={regenerate}
            disabled={busy}
            className="btn btn--small"
          >
            {busy ? '…' : 'Regenerate'}
          </button>
        </div>
      </div>

      {error && <p className="error">{error}</p>}

      <div className="remediation-panel__grid">
        {SECTIONS.map((s) => {
          const isEditing = editing === s.key;
          const value = row?.[s.key];
          return (
            <article key={s.key} className="remediation-card">
              <header>
                <span className="remediation-card__icon" aria-hidden>
                  {s.icon}
                </span>
                <h3>{s.title}</h3>
                {!isEditing && (
                  <button
                    type="button"
                    className="btn btn--ghost btn--tiny"
                    onClick={() => startEdit(s.key)}
                  >
                    edit
                  </button>
                )}
              </header>
              <p className="remediation-card__hint muted">{s.hint}</p>

              {isEditing ? (
                <>
                  <textarea
                    rows={8}
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    className="remediation-card__editor"
                  />
                  <div className="remediation-card__actions">
                    <button
                      type="button"
                      className="btn btn--primary btn--small"
                      onClick={saveEdit}
                      disabled={busy}
                    >
                      {busy ? 'Saving…' : 'Save'}
                    </button>
                    <button
                      type="button"
                      className="btn btn--ghost btn--small"
                      onClick={cancelEdit}
                      disabled={busy}
                    >
                      Cancel
                    </button>
                  </div>
                </>
              ) : value ? (
                <Markdown text={value} />
              ) : (
                <p className="muted">No content yet — click Regenerate.</p>
              )}
            </article>
          );
        })}
      </div>

      {Array.isArray(row?.sources) && row.sources.length > 0 && (
        <details className="remediation-panel__sources">
          <summary>Sources ({row.sources.length})</summary>
          <ul>
            {row.sources.map((s, i) => (
              <li key={i}>
                <span className="badge badge--muted">{s.kind}</span>{' '}
                <a href={s.url} target="_blank" rel="noreferrer noopener">
                  {s.label}
                </a>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

// Very small, dependency-free markdown renderer covering the subset that
// the LLM/stub produce: paragraphs, bullet lists, inline `code`, links,
// **bold**. Anything richer can drop in react-markdown later — this keeps
// the bundle untouched.
function Markdown({ text }) {
  if (!text) return null;
  const blocks = text.split(/\n{2,}/);
  return (
    <div className="remediation-md">
      {blocks.map((block, i) => {
        const lines = block.split('\n');
        const isList = lines.every((l) => /^\s*[-*]\s+/.test(l));
        if (isList) {
          return (
            <ul key={i}>
              {lines.map((l, j) => (
                <li key={j}>
                  <Inline text={l.replace(/^\s*[-*]\s+/, '')} />
                </li>
              ))}
            </ul>
          );
        }
        return (
          <p key={i}>
            <Inline text={block} />
          </p>
        );
      })}
    </div>
  );
}

function Inline({ text }) {
  // [label](url)
  const parts = [];
  let last = 0;
  const re = /\[([^\]]+)\]\(([^)]+)\)|`([^`]+)`|\*\*([^*]+)\*\*/g;
  let m;
  let key = 0;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    if (m[1]) {
      parts.push(
        <a key={key++} href={m[2]} target="_blank" rel="noreferrer noopener">
          {m[1]}
        </a>
      );
    } else if (m[3]) {
      parts.push(<code key={key++}>{m[3]}</code>);
    } else if (m[4]) {
      parts.push(<strong key={key++}>{m[4]}</strong>);
    }
    last = m.index + m[0].length;
  }
  if (last < text.length) parts.push(text.slice(last));
  return <>{parts}</>;
}
