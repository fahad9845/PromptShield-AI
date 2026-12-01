import { useEffect, useState } from 'react'
import { API_BASE_URL, HEALTH_URL, useHealth } from './hooks/useHealth.js'
import ChatPlayground from './ChatPlayground.jsx'
import TargetApplications from './TargetApplications.jsx'
import ScanPage from './ScanPage.jsx'
import Dashboard from './Dashboard.jsx'
import ReviewCenter from './ReviewCenter.jsx'
import FirewallPage from './FirewallPage.jsx'
import RagTestPage from './RagTestPage.jsx'
import LlmScanPage from './LlmScanPage.jsx'
import HowToUseModal from './HowToUseModal.jsx'
import HelpGuidePage from './HelpGuidePage.jsx'
import DemoModePanel from './DemoModePanel.jsx'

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

export function SystemMonitor({ health }) {
  const [monitor, setMonitor] = useState(null)
  const [latencyMs, setLatencyMs] = useState(null)
  const [checking, setChecking] = useState(false)

  async function refreshAll() {
    setChecking(true)
    const started = performance.now()
    health.refresh()
    try {
      const [olRes, tRes] = await Promise.all([
        fetch(`${API_BASE_URL}/api/firewall/ollama-status`, { cache: 'no-store' }).then(r => r.ok ? r.json() : null).catch(() => null),
        fetch(`${API_BASE_URL}/api/targets`, { cache: 'no-store' }).then(r => r.ok ? r.json() : []).catch(() => []),
      ])
      setLatencyMs(Math.round(performance.now() - started))
      setMonitor({ ollama: olRes, targets: Array.isArray(tRes) ? tRes : [] })
    } finally {
      setChecking(false)
    }
  }

  useEffect(() => {
    refreshAll()
  }, [])

  const backendState = health.status === 'connected' ? 'operational' : health.status === 'loading' ? 'warning' : 'offline'
  const ollamaReachable = Boolean(monitor?.ollama?.ollama?.reachable)
  const connectedTargets = (monitor?.targets ?? []).filter(t => t.connection_status === 'connected').length
  const totalTargets = (monitor?.targets ?? []).length

  const badge = (state, label) => (
    <span className={`sys-badge ${state}`}>
      <span className="status-dot" />
      {label}
    </span>
  )

  return (
    <section className="panel foundation-panel" aria-labelledby="status-details-heading">
      <div className="section-heading">
        <h2 id="status-details-heading">Real-time system monitor</h2>
        <button type="button" className="button secondary small" onClick={refreshAll} disabled={checking}>
          {checking ? 'Refreshing…' : 'Refresh Status'}
        </button>
      </div>
      <p className="section-description">Green = Working normally, Orange = Needs attention, Red = Not connected. Checked live from your local services.</p>
      <dl className="endpoint-details">
        <dt>Backend server &amp; API</dt><dd>{badge(backendState, backendState === 'operational' ? 'Working normally' : backendState === 'warning' ? 'Needs attention' : 'Not connected')}</dd>
        <dt>Frontend UI</dt><dd>{badge('operational', 'Working normally')}</dd>
        <dt>SQLite database</dt><dd>{badge(health.status === 'connected' ? 'operational' : 'offline', health.status === 'connected' ? 'Working normally' : 'Not connected')}</dd>
        <dt>Ollama AI models</dt><dd>{badge(ollamaReachable ? 'operational' : health.status === 'connected' ? 'warning' : 'offline', ollamaReachable ? `Working normally (${monitor.ollama.ollama.models.length} models)` : 'Needs attention')}</dd>
        <dt>Target applications</dt><dd>{badge(connectedTargets > 0 ? 'operational' : totalTargets > 0 ? 'warning' : 'offline', connectedTargets > 0 ? `Working normally (${connectedTargets}/${totalTargets})` : totalTargets > 0 ? 'Needs attention' : 'Not connected')}</dd>
        <dt>Response latency</dt><dd>{latencyMs !== null ? `${latencyMs} ms` : 'Measuring…'}</dd>
        <dt>Last health check</dt><dd>{health.checkedAt ? health.checkedAt.toLocaleTimeString() : 'Pending'}</dd>
      </dl>
      {(!ollamaReachable || backendState !== 'operational' || connectedTargets === 0) && (
        <p className="scan-note" style={{ marginTop: '10px' }}>
          <strong>How to fix connection problems:</strong> Ensure the backend is running on port 8000, the sample AI app is running on port 8001, Ollama is running locally, and at least one target is connected in Target Applications.
        </p>
      )}
    </section>
  )
}

function readPage() { return ({ '#status': 'status', '#chat': 'chat', '#targets': 'targets', '#scans': 'scans', '#llm-scan': 'llm-scan', '#benchmarks': 'benchmarks', '#firewall': 'firewall', '#rag-test': 'rag-test', '#reviews': 'reviews', '#help': 'help' })[window.location.hash] ?? 'dashboard' }

export default function App() {
  const health = useHealth()
  const [page, setPage] = useState(readPage)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [reviewSession, setReviewSession] = useState(null)
  const [tutorialOpen, setTutorialOpen] = useState(false)
  const [demoOpen, setDemoOpen] = useState(false)
  const [toast, setToast] = useState('')

  function notify(msg) {
    setToast(msg)
    setTimeout(() => setToast(''), 4500)
  }

  useEffect(() => {
    const updatePage = () => setPage(readPage())
    window.addEventListener('hashchange', updatePage)
    return () => window.removeEventListener('hashchange', updatePage)
  }, [])
  const pageTitle = ({ dashboard: 'Dashboard', chat: 'Chat playground', targets: 'Target Applications', scans: 'Scans & Benchmarks', 'llm-scan': 'LLM scan', benchmarks: 'Scans & Benchmarks', firewall: 'Prompt Firewall', 'rag-test': 'RAG Test', reviews: 'Human Review Center', status: 'System status', help: 'Help & User Guide' })[page]
  const pageDescription = ({
    dashboard: 'Cybersecurity command center built from real persisted SQLite scans, firewall logs, and human reviews.',
    chat: 'Interactive AI security playground to test normal vs suspicious prompts against local targets.',
    targets: 'Register, configure, test, edit, and delete authorized local AI applications.',
    scans: 'Run controlled security suites, import unseen safe test sets, compare models, and export reports.',
    'llm-scan': 'Connect or upload any LLM model, run NVIDIA Garak-aligned probes, and inspect root-cause diagnostics.',
    benchmarks: 'Run controlled security suites, import unseen safe test sets, compare models, and export reports.',
    firewall: 'Inspect prompts in real time with configurable ALLOW / HUMAN REVIEW / BLOCK thresholds.',
    'rag-test': 'Test RAG documents and retrieval pipelines for embedded instructions and data poisoning.',
    reviews: 'Human-in-the-loop review queue for Prompt Firewall decisions and automated scan findings.',
    status: 'Real-time health, latency, database, AI model, and target connectivity monitor.',
    help: 'Visual step-by-step tutorials and troubleshooting for every PromptShield AI feature.',
  })[page]
  useEffect(() => { document.title = `PromptShield AI | ${pageTitle}` }, [pageTitle])

  return (
    <div className={`app-shell ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}>
      <a className="skip-link" href="#main-content">Skip to content</a>
      <aside className="sidebar">
        <a className="brand" href="#dashboard" aria-label="PromptShield AI home"><span className="brand-mark"><Icon name="shield" /></span><span>PromptShield <span className="brand-ai">AI</span><small>AI SECURITY WORKSPACE</small></span></a>
        <nav aria-label="Main navigation">
          <div className="nav-section-label">OVERVIEW</div>
          <a className={`nav-link ${page === 'dashboard' ? 'active' : ''}`} href="#dashboard" aria-current={page === 'dashboard' ? 'page' : undefined}><Icon name="grid" />Dashboard</a>
          <a className={`nav-link ${page === 'status' ? 'active' : ''}`} href="#status" aria-current={page === 'status' ? 'page' : undefined}><Icon name="pulse" />System status</a>

          <div className="nav-section-label" style={{ marginTop: '10px' }}>SECURITY TESTING</div>
          <a className={`nav-link ${page === 'targets' ? 'active' : ''}`} href="#targets" aria-current={page === 'targets' ? 'page' : undefined}><Icon name="layers" />Target Applications</a>
          <a className={`nav-link ${page === 'chat' ? 'active' : ''}`} href="#chat" aria-current={page === 'chat' ? 'page' : undefined}><Icon name="terminal" />Chat playground</a>
          <a className={`nav-link ${page === 'scans' || page === 'benchmarks' ? 'active' : ''}`} href="#scans" aria-current={page === 'scans' || page === 'benchmarks' ? 'page' : undefined}><Icon name="shield" />Scans &amp; Benchmarks</a>
          <a className={`nav-link ${page === 'llm-scan' ? 'active' : ''}`} href="#llm-scan" aria-current={page === 'llm-scan' ? 'page' : undefined}><Icon name="code" />LLM scan</a>
          <a className={`nav-link ${page === 'rag-test' ? 'active' : ''}`} href="#rag-test" aria-current={page === 'rag-test' ? 'page' : undefined}><Icon name="database" />RAG Test</a>

          <div className="nav-section-label" style={{ marginTop: '10px' }}>PROTECTION</div>
          <a className={`nav-link ${page === 'firewall' ? 'active' : ''}`} href="#firewall" aria-current={page === 'firewall' ? 'page' : undefined}><Icon name="pulse" />Prompt Firewall</a>
          <a className={`nav-link ${page === 'reviews' ? 'active' : ''}`} href="#reviews" aria-current={page === 'reviews' ? 'page' : undefined}><Icon name="info" />Human review</a>

          <div className="nav-section-label" style={{ marginTop: '10px' }}>SUPPORT</div>
          <a className={`nav-link ${page === 'help' ? 'active' : ''}`} href="#help" aria-current={page === 'help' ? 'page' : undefined}><Icon name="layers" />Help &amp; User Guide</a>
        </nav>
        <div className="sidebar-bottom"><div className="foundation-note"><Icon name="layers" /><strong>Local security evaluation</strong><p>Controlled tests use synthetic data and an authorized local target.</p><span className="step-tag">LOCAL DEMO</span></div><div className="sidebar-version"><span>PromptShield AI</span><span>v0.1.0</span></div></div>
      </aside>

      <div className="main-shell">
        <header className="topbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <button type="button" className="button secondary small" aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'} onClick={() => setSidebarCollapsed(c => !c)}>
              {sidebarCollapsed ? '☰ Menu' : '« Hide'}
            </button>
            <span className="muted">Workspace</span><span className="breadcrumb-slash">/</span><span>{pageTitle}</span>
          </div>
          <div className={`header-status ${health.status}`}><span className="status-dot" />Foundation API: {statusLabels[health.status]}</div>
        </header>
        <main id="main-content" tabIndex="-1">
          {toast && <div className="toast-banner" role="status">{toast}</div>}
          <div className="page-heading">
            <div><p className="eyebrow">YOUR AI SECURITY WORKSPACE</p><h1>{pageTitle}</h1><p className="page-description">{pageDescription}</p></div>
            <div className="page-heading-actions">
              <button type="button" className="button secondary small" onClick={() => setDemoOpen(true)}>Demo Mode</button>
              {page !== 'help' && (
                <button type="button" className="button primary small" onClick={() => setTutorialOpen(true)}>How to Use</button>
              )}
            </div>
          </div>

          {page === 'scans' || page === 'benchmarks' ? <ScanPage initialTab={page === 'benchmarks' ? 'benchmarks' : 'suites'} />
            : page === 'llm-scan' ? <LlmScanPage />
              : page === 'firewall' ? <FirewallPage />
              : page === 'rag-test' ? <RagTestPage />
              : page === 'targets' ? <TargetApplications />
              : page === 'chat' ? <ChatPlayground />
                : page === 'reviews' ? <ReviewCenter session={reviewSession} onSessionChange={setReviewSession} />
                  : page === 'help' ? <HelpGuidePage onTryDemo={t => { window.location.hash = t.demoHash; setDemoOpen(true) }} />
                  : page === 'dashboard' ? <Dashboard onOpenDemo={() => setDemoOpen(true)} />
                    : <div className="content-grid"><ConnectionPanel health={health} /><SystemMonitor health={health} /></div>}
          {tutorialOpen && (
            <HowToUseModal
              pageId={page === 'benchmarks' ? 'scans' : page}
              onClose={() => setTutorialOpen(false)}
              onTryDemo={t => { setTutorialOpen(false); window.location.hash = t.demoHash; setDemoOpen(true) }}
            />
          )}
          {demoOpen && <DemoModePanel onClose={() => setDemoOpen(false)} onNotify={notify} />}
          <footer className="page-footer"><span>PromptShield AI <span className="footer-dot">·</span> Local synthetic security evaluation</span><span>Results are model- and run-dependent; findings require human review.</span></footer>
        </main>
      </div>
    </div>
  )
}
