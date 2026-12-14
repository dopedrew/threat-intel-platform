import React, { useState, useEffect } from 'react';
import { Routes, Route, NavLink, useNavigate } from 'react-router-dom';
import Dashboard from './pages/Dashboard';
import Vulnerabilities from './pages/Vulnerabilities';
import VulnDetail from './pages/VulnDetail';
import ThreatActors from './pages/ThreatActors';
import ActorDetail from './pages/ActorDetail';
import Tooling from './pages/Tooling';
import ToolingDetail from './pages/ToolingDetail';
import Incidents from './pages/Incidents';
import Feed from './pages/Feed';
import PatchTracker from './pages/PatchTracker';
import AttackMatrix from './pages/AttackMatrix';
import EpssScatter from './pages/EpssScatter';
import ActorKev from './pages/ActorKev';
import Search from './pages/Search';
import Hunts from './pages/Hunts';
import Webhooks from './pages/Webhooks';
import Assessments from './pages/Assessments';
import AttackMap from './pages/AttackMap';
import { useApi } from './hooks/useApi';

const NAV_LINKS = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/vulns', label: 'Vulnerabilities' },
  { to: '/actors', label: 'Threat Actors' },
  { to: '/tooling', label: 'Tooling' },
  { to: '/incidents', label: 'Incidents' },
  { to: '/feed', label: 'Feed' },
  { to: '/patches', label: 'Patch Tracker' },
  { to: '/attack', label: 'ATT&CK Matrix' },
  { to: '/map', label: 'Threat Map' },
  { to: '/scatter', label: 'EPSS×CVSS' },
  { to: '/actor-kev', label: 'Actor → KEV' },
  { to: '/hunts', label: 'Hunts' },
  { to: '/webhooks', label: 'Webhooks' },
  { to: '/assessments', label: 'Assessments' },
];

function Chrome() {
  const { data: health } = useApi('/api/health');
  const online = health?.ok === true;
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  const submit = (e) => {
    e.preventDefault();
    if (q.trim().length >= 2) navigate(`/search?q=${encodeURIComponent(q.trim())}`);
  };

  const dateStr = now.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' });
  const timeStr = now.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', second: '2-digit' });

  return (
    <div className="chrome">
      <header className="app-header">
        <NavLink to="/" className="brand">
          <span className="brand-mark">C3</span>
          <span>
            <span className="brand-title">C3 Security · CTI</span>
            <span className="brand-sub">Real-time cyber threat intelligence · {dateStr}</span>
          </span>
        </NavLink>

        <div className="header-right">
          <div className="live-stamp">
            <span className={`pulse-dot${online ? '' : ' off'}`} />
            {online ? `LIVE · ${timeStr}` : 'OFFLINE'}
          </div>
          <form onSubmit={submit} className="header-search">
            <input
              className="search-input"
              placeholder="Search CVE, vendor, IOC…"
              value={q}
              onChange={e => setQ(e.target.value)}
            />
          </form>
        </div>
      </header>

      <nav className="app-nav">
        <div className="nav-scroll">
          {NAV_LINKS.map(({ to, label, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) => `nav-tab${isActive ? ' active' : ''}`}
            >
              {label}
            </NavLink>
          ))}
        </div>
      </nav>
    </div>
  );
}

export default function App() {
  return (
    <>
      <Chrome />
      <main>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/vulns" element={<Vulnerabilities />} />
          <Route path="/vulns/:cve_id" element={<VulnDetail />} />
          <Route path="/actors" element={<ThreatActors />} />
          <Route path="/actors/:id" element={<ActorDetail />} />
          <Route path="/tooling" element={<Tooling />} />
          <Route path="/tooling/:id" element={<ToolingDetail />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/feed" element={<Feed />} />
          <Route path="/patches" element={<PatchTracker />} />
          <Route path="/attack" element={<AttackMatrix />} />
          <Route path="/map" element={<AttackMap />} />
          <Route path="/scatter" element={<EpssScatter />} />
          <Route path="/actor-kev" element={<ActorKev />} />
          <Route path="/search" element={<Search />} />
          <Route path="/hunts" element={<Hunts />} />
          <Route path="/webhooks" element={<Webhooks />} />
          <Route path="/assessments" element={<Assessments />} />
        </Routes>
      </main>
    </>
  );
}
