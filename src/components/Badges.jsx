import React from 'react';

const SEVERITY_CLASS = {
  CRITICAL: 'badge-critical',
  HIGH:     'badge-high',
  MEDIUM:   'badge-medium',
  LOW:      'badge-low',
  INFO:     'badge-info',
};

export function SeverityBadge({ severity }) {
  if (!severity) return <span className="badge badge-unknown">N/A</span>;
  const cls = SEVERITY_CLASS[severity.toUpperCase()] || 'badge-unknown';
  return <span className={`badge ${cls}`}>{severity}</span>;
}

export function KevBadge() {
  return <span className="badge badge-kev">KEV</span>;
}
