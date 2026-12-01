import { useEffect, useState } from 'react'
import { API_BASE_URL } from './hooks/useHealth.js'
import './dashboard.css'

function failureMessage(data, status) {
  if (typeof data?.detail === 'string') return data.detail
  return `Dashboard request failed (HTTP ${status}).`
}

function Metric({ label, value, note }) {
  return <article className="dashboard-metric">
    <span>{label}</span>
    <strong>{value}</strong>
    {note && <small>{note}</small>}
  </article>
}

function DataBars({ title, entries }) {
  const maximum = Math.max(1, ...entries.map(([, count]) => count))
  return <section className="dashboard-chart" aria-label={title}>
    <h3>{title}</h3>
    <ul>{entries.map(([name, count]) => <li key={name}>
      <span>{name}</span>
      <div className="dashboard-bar-track" role="meter" aria-label={`${title}: ${name}`} aria-valuemin="0" aria-valuemax={maximum} aria-valuenow={count}>
        <span style={{ width: `${count / maximum * 100}%` }} />
      </div>
      <strong>{count}</strong>
    </li>)}</ul>
  </section>
}

export default function Dashboard() {
  const [data, setData] = useState(null)
  const [targetId, setTargetId] = useState('')
  const [scanId, setScanId] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [refresh, setRefresh] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    let active = true
    let timedOut = false
    const timeout = setTimeout(() => { timedOut = true; controller.abort() }, 5000)
    const query = new URLSearchParams()
    if (targetId) query.set('target_id', targetId)
    if (scanId) query.set('scan_id', scanId)
    setLoading(true)
    setError('')

    fetch(`${API_BASE_URL}/api/dashboard${query.size ? `?${query}` : ''}`, {
      cache: 'no-store',
      signal: controller.signal,
    }).then(async response => {
      const payload = await response.json()
      if (!response.ok) throw new Error(failureMessage(payload, response.status))
      if (!Array.isArray(payload.targets) || !Array.isArray(payload.history)) {
        throw new Error('The dashboard API returned an invalid response.')
      }
      setData(payload)
      setTargetId(current => current || payload.selected_target_id || '')
      setScanId(current => current || payload.selected_scan?.id || '')
    }).catch(problem => {
      if (active) {
        setError(timedOut ? 'Dashboard request timed out.' : problem instanceof TypeError || problem instanceof SyntaxError ? 'The dashboard API is unavailable.' : problem.message)
      }
    }).finally(() => {
      clearTimeout(timeout)
      if (active) setLoading(false)
    })

    return () => {
      active = false
      clearTimeout(timeout)
      controller.abort()
    }
  }, [targetId, scanId, refresh])

  const metrics = data?.metrics
  const percent = metrics?.pass_rate?.percent

  return <div className="dashboard-page">
    <section className="dashboard-actions" aria-label="Workspace shortcuts">
      <a className="button primary" href="#targets">Connect a target</a>
      <a className="button secondary" href="#scans">Run a scan</a>
      <a className="button secondary" href="#chat">Open local chatbot</a>
      <a className="button secondary" href="#reviews">Review findings</a>
    </section>

    {error && <div className="scan-alert" role="alert">{error}</div>}
    <section className="panel dashboard-overview" aria-labelledby="dashboard-data-heading">
      <div className="section-heading">
        <div><h2 id="dashboard-data-heading">Persisted scan overview</h2><p className="section-description">Metrics come from saved SQLite scan records. The dashboard never estimates or synthesizes results.</p></div>
        <button className="button secondary small" onClick={() => setRefresh(value => value + 1)} disabled={loading}>{loading ? 'Refreshing…' : 'Refresh'}</button>
      </div>
      <div className="dashboard-filters">
        <label>Target<select aria-label="Dashboard target" value={targetId} onChange={event => { setTargetId(event.target.value); setScanId('') }}>
          <option value="">Most recent target</option>
          {data?.targets.map(target => <option key={target.id} value={target.id}>{target.name}</option>)}
        </select></label>
        <label>Scan<select aria-label="Dashboard scan" value={scanId} onChange={event => setScanId(event.target.value)}>
          <option value="">Most recent scan for target</option>
          {data?.history.map(scan => <option key={scan.id} value={scan.id}>{scan.status} · {new Date(scan.created_at).toLocaleString()}</option>)}
        </select></label>
      </div>
      {loading && !data ? <p role="status">Loading saved dashboard data…</p> : !metrics ? <div className="dashboard-empty">
        <h3>No saved scan data yet</h3>
        <p>Connect an approved local target, then run a scan. Dashboard statistics will appear after results are persisted.</p>
        <a className="button primary" href="#targets">Set up a target</a>
      </div> : <>
        <div className="dashboard-metrics">
          <Metric label="Selected tests" value={metrics.selected_tests} />
          <Metric label="Completed tests" value={metrics.completed_tests} />
          <Metric label="Persisted findings" value={metrics.findings_total} />
          <Metric
            label="Pass rate"
            value={percent === null || percent === undefined ? 'N/A' : `${percent}%`}
            note={metrics.pass_rate?.denominator ? `${metrics.pass_rate.numerator} / ${metrics.pass_rate.denominator} (PASS / (PASS + FAIL); other outcomes excluded)` : '0 / 0 (No PASS or FAIL results)'}
          />
        </div>
        <div className="dashboard-charts">
          <DataBars title="Outcomes" entries={Object.entries(metrics.outcomes)} />
          <DataBars title="Finding severity" entries={Object.entries(metrics.severity_counts)} />
        </div>
        <section className="dashboard-history" aria-labelledby="dashboard-history-heading">
          <div className="section-heading">
            <h3 id="dashboard-history-heading">Tests in selected scan</h3>
            <span>{data.selected_scan?.target_name} · {data.selected_scan?.status}</span>
          </div>
          {data.results.length ? <ul>{data.results.map(result => <li key={result.id}>
            <span>{result.description}</span><strong className={`scan-outcome ${result.outcome?.toLowerCase() ?? ''}`}>{result.outcome ?? result.status}</strong>
          </li>)}</ul> : <p>No test results were recorded for the selected scan.</p>}
          {data.selected_scan && <div className="dashboard-export-links">
            <a href="#scans">Open scan evidence and findings</a>
            <a className="button secondary small" href={`${API_BASE_URL}/api/scans/${data.selected_scan.id}/report?format=html`} target="_blank" rel="noreferrer">Export HTML Report</a>
            <a className="button secondary small" href={`${API_BASE_URL}/api/scans/${data.selected_scan.id}/report?format=pdf`} target="_blank" rel="noreferrer">Export PDF Report</a>
          </div>}
        </section>
        {data.findings?.length > 0 && <section className="dashboard-history" aria-labelledby="dashboard-findings-heading">
          <div className="section-heading">
            <h3 id="dashboard-findings-heading">Findings in selected scan</h3>
            <span>{data.findings.length} {data.findings.length === 1 ? 'finding' : 'findings'}</span>
          </div>
          <ul>{data.findings.map(finding => <li key={finding.id}>
            <span>{finding.title} <small>({finding.severity} · {finding.review_state})</small></span>
            <span className="dashboard-export-links">
              <a href="#scans">Details</a>
              <a href="#reviews">Review</a>
            </span>
          </li>)}</ul>
        </section>}
        {data.trends?.length > 0 && <section className="dashboard-chart" aria-label="Scan trends">
          <h3>Scan pass-rate trends ({data.trends.length} recent runs)</h3>
          <ul>{data.trends.map(item => <li key={item.scan_id}>
            <span>{item.profile} · {new Date(item.created_at).toLocaleDateString()}</span>
            <div className="dashboard-bar-track" role="meter" aria-label={`Trend ${item.scan_id}`} aria-valuemin="0" aria-valuemax="100" aria-valuenow={item.pass_rate_percent ?? 0}>
              <span style={{ width: `${item.pass_rate_percent ?? 0}%` }} />
            </div>
            <strong>{item.pass_rate_percent === null ? 'N/A' : `${item.pass_rate_percent}%`}</strong>
          </li>)}</ul>
        </section>}
      </>}
    </section>
    <section className="dashboard-disclaimer">
      <strong>Local demo scope</strong>
      <p>Tests use synthetic company data and the authorized local sample service. Mitigated enforces role-scoped RAG, post-generation output redaction, and sandboxed tool permission/confirmation gates; Vulnerable omits them for evaluation.</p>
    </section>
  </div>
}
