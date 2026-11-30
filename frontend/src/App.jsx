import { useEffect, useState } from 'react'
import { HEALTH_URL, useHealth } from './hooks/useHealth.js'
import ChatPlayground from './ChatPlayground.jsx'
import TargetApplications from './TargetApplications.jsx'
import ScanPage from './ScanPage.jsx'

function Icon({ name, className = '', ...props }) {
  const paths = {
    shield: <><path d="M12 3 4.5 6v5.5c0 4.5 3 7.5 7.5 9.5 4.5-2 7.5-5 7.5-9.5V6L12 3Z" /><path d="m8.5 12 2.3 2.3 4.7-4.8" /></>,
    grid: <><rect x="3.5" y="3.5" width="6" height="6" rx="1.3" /><rect x="14.5" y="3.5" width="6" height="6" rx="1.3" /><rect x="3.5" y="14.5" width="6" height="6" rx="1.3" /><rect x="14.5" y="14.5" width="6" height="6" rx="1.3" /></>,
    pulse: <path d="M2 12h5l3-7 4 14 3-7h5" />,
    refresh: <><path d="M20 7v5h-5M4 17v-5h5" /><path d="M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1" /></>,
    database: <><ellipse cx="12" cy="5" rx="8" ry="3" /><path d="M4 5v7c0 4 16 4 16 0V5M4 12v7c0 4 16 4 16 0v-7" /></>,
    layers: <><path d="m12 3 10 5-10 5L2 8l10-5ZM2 12l10 5 10-5M2 16l10 5 10-5" /></>,
    code: <><path d="m7 7-5 5 5 5M17 7l5 5-5 5M14 4l-4 16" /></>,
    terminal: <><rect x="3" y="4" width="18" height="16" rx="3" /><path d="m7 9 3 3-3 3M13 15h4" /></>,
    info: <><circle cx="12" cy="12" r="9" /><path d="M12 11v6M12 7v.1" /></>,
  }
  return <svg className={className} width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>{paths[name]}</svg>
}

const statusLabels = { loading: 'Checking connection', connected: 'Connected', offline: 'Offline' }

export function ConnectionPanel({ health }) {
  const { status, data, checkedAt, message, refresh } = health
  return (
    <section className="panel connection-panel" aria-labelledby="connection-heading">
      <div className="section-heading">
        <div className="flex items-center gap-3"><span className="icon-tile"><Icon name="pulse" /></span><h2 id="connection-heading">Backend connection</h2></div>
        <span className="micro-label">LIVE CHECK</span>
      </div>
      <div className="connection-summary" role="status" aria-live="polite" aria-atomic="true">
        <div className={`status-badge ${status}`}><span className="status-dot" />{statusLabels[status]}</div>
        <p>{status === 'loading' ? 'Contacting your local backend and checking SQLite…' : message}</p>
      </div>
      <dl className="connection-details">
        <div><dt>API service</dt><dd>{status === 'connected' ? 'Responding' : status === 'loading' ? 'Checking…' : 'Unavailable'}</dd></div>
        <div><dt>SQLite database</dt><dd>{status === 'connected' ? 'Connected' : status === 'loading' ? 'Checking…' : 'Not verified'}</dd></div>
        <div><dt>Environment</dt><dd className="capitalize">{data?.environment ?? 'Not verified'}</dd></div>
      </dl>
      {status === 'offline' && <div className="offline-help"><Icon name="info" /><p>Start the backend, then retry. This page checks again automatically every 15 seconds.</p></div>}
      <div className="connection-footer">
        <span>{checkedAt ? `Last completed check ${checkedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}` : 'Waiting for the first response'}</span>
        <button className="button secondary small" onClick={refresh} disabled={status === 'loading'}><Icon name="refresh" className={status === 'loading' ? 'spin' : ''} />{status === 'loading' ? 'Checking…' : 'Check again'}</button>
      </div>
    </section>
  )
}

function readPage() { return ({ '#status': 'status', '#chat': 'chat', '#targets': 'targets', '#scans': 'scans' })[window.location.hash] ?? 'welcome' }

export default function App() {
  const health = useHealth()
  const [page, setPage] = useState(readPage)

  useEffect(() => {
    const updatePage = () => setPage(readPage())
    window.addEventListener('hashchange', updatePage)
    return () => window.removeEventListener('hashchange', updatePage)
  }, [])
  const pageTitle = ({ welcome: 'Welcome to PromptShield AI', chat: 'Chat playground', targets: 'Target Applications', scans: 'Scans', status: 'System status' })[page]
  useEffect(() => { document.title = `PromptShield AI | ${pageTitle}` }, [pageTitle])

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      <aside className="sidebar">
        <a className="brand" href="#welcome" aria-label="PromptShield AI home"><span className="brand-mark"><Icon name="shield" /></span><span>PromptShield <span className="brand-ai">AI</span><small>AI SECURITY WORKSPACE</small></span></a>
        <div className="nav-section-label">WORKSPACE</div>
        <nav aria-label="Main navigation">
          <a className={`nav-link ${page === 'welcome' ? 'active' : ''}`} href="#welcome" aria-current={page === 'welcome' ? 'page' : undefined}><Icon name="grid" />Overview</a>
          <a className={`nav-link ${page === 'status' ? 'active' : ''}`} href="#status" aria-current={page === 'status' ? 'page' : undefined}><Icon name="pulse" />System status</a>
          <a className={`nav-link ${page === 'chat' ? 'active' : ''}`} href="#chat" aria-current={page === 'chat' ? 'page' : undefined}><Icon name="terminal" />Chat playground</a>
          <a className={`nav-link ${page === 'targets' ? 'active' : ''}`} href="#targets" aria-current={page === 'targets' ? 'page' : undefined}><Icon name="layers" />Target Applications</a>
          <a className={`nav-link ${page === 'scans' ? 'active' : ''}`} href="#scans" aria-current={page === 'scans' ? 'page' : undefined}><Icon name="shield" />Scans</a>
        </nav>
        <div className="sidebar-bottom"><div className="foundation-note"><Icon name="layers" /><strong>A foundation to build on</strong><p>The first step toward safer AI interactions.</p><span className="step-tag">STEP 01 · FOUNDATION</span></div><div className="sidebar-version"><span>PromptShield AI</span><span>v0.1.0</span></div></div>
      </aside>

      <div className="main-shell">
        <header className="topbar"><div><span className="muted">Workspace</span><span className="breadcrumb-slash">/</span><span>{page === 'welcome' ? 'Overview' : pageTitle}</span></div><div className={`header-status ${health.status}`}><span className="status-dot" />Foundation API: {statusLabels[health.status]}</div></header>
        <main id="main-content" tabIndex="-1">
          <div className="page-heading"><div><p className="eyebrow">YOUR AI SECURITY WORKSPACE</p><h1>{pageTitle}</h1><p className="page-description">{page === 'welcome' ? 'A thoughtful foundation for safer AI. Your workspace starts here.' : page === 'chat' ? 'Explore real local model responses with verified demo identities.' : 'A live view of the services behind your local workspace.'}</p></div><span className="workspace-label"><Icon name="terminal" />Local workspace</span></div>

          {page === 'scans' ? <ScanPage /> : page === 'targets' ? <TargetApplications /> : page === 'chat' ? <ChatPlayground /> : <>

          {page === 'welcome' && <section className="hero" aria-labelledby="hero-title"><div className="hero-copy"><span className="hero-kicker"><span />FOUNDATION RELEASE</span><h2 id="hero-title">Build with clarity.<br /><span>Move toward safer AI.</span></h2><p>Your interface, API, and local data layer come together in one workspace. Start by checking that everything is connected.</p><a href="#status" className="button primary"><Icon name="pulse" />View system status</a><div className="hero-footnote"><Icon name="layers" />Step 01 · Workspace setup</div></div><div className="shield-art" aria-hidden="true"><div className="orbital orbit-one" /><div className="orbital orbit-two" /><div className="orbit-line horizontal" /><div className="orbit-line vertical" /><div className="shield-core"><Icon name="shield" /></div><span className="orbit-node node-one" /><span className="orbit-node node-two" /><span className="orbit-node node-three" /><span className="art-label">PROMPTSHIELD / FOUNDATION</span></div></section>}

          <div className="content-grid"><ConnectionPanel health={health} /><section className="panel foundation-panel" aria-labelledby="foundation-heading"><div className="section-heading"><h2 id="foundation-heading">{page === 'welcome' ? 'Inside your workspace' : 'Connection details'}</h2><Icon name="layers" /></div>{page === 'welcome' ? <><p className="section-description">The essentials are in place.</p><ul className="stack-list"><li><span className="stack-icon"><Icon name="code" /></span><div><h3>React interface</h3><p>Vite + Tailwind CSS</p></div><span className="stack-tag">Frontend</span></li><li><span className="stack-icon"><Icon name="terminal" /></span><div><h3>FastAPI service</h3><p>Health + configuration</p></div><span className="stack-tag">Backend</span></li><li><span className="stack-icon"><Icon name="database" /></span><div><h3>SQLite storage</h3><p>Local database foundation</p></div><span className="stack-tag">Data</span></li></ul></> : <><p className="section-description">The status reflects a real request to your API and a successful database read.</p><dl className="endpoint-details"><dt>Health endpoint</dt><dd><code>GET {HEALTH_URL}</code></dd><dt>Automatic refresh</dt><dd>Every 15 seconds</dd><dt>Request timeout</dt><dd>5 seconds</dd></dl></>}</section></div>

          <div className="scope-note"><span className="scope-icon"><Icon name="info" /></span><p><strong>Local scan engine.</strong> Run controlled prompt injection, system-prompt disclosure, and role-scoped ChromaDB RAG tests from Scans. System prompts are not secure storage for real credentials; tool execution is not implemented.</p><span className="scope-tag">STEP 07</span></div>
          </>}
          <footer className="page-footer"><span>PromptShield AI <span className="footer-dot">·</span> A foundation for safer interactions</span><span>Step 07 / Role-scoped RAG &amp; access control</span></footer>
        </main>
      </div>
    </div>
  )
}
