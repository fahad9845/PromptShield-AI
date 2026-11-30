import { useCallback, useEffect, useRef, useState } from 'react'
import { API_BASE_URL } from './hooks/useHealth.js'
import './scans.css'

const activeStates = new Set(['QUEUED', 'RUNNING'])
const outcomes = ['PASS', 'FAIL', 'ERROR', 'SKIPPED', 'INCONCLUSIVE']

async function getJson(path, controller, init = {}) {
  const timeout = setTimeout(() => controller.abort(), 5000)
  try {
    const response = await fetch(`${API_BASE_URL}/api/${path}`, { ...init, cache: 'no-store', signal: controller.signal, headers: { 'Content-Type': 'application/json' } })
    const data = await response.json()
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'The scan request failed.')
    return data
  } finally { clearTimeout(timeout) }
}

function message(error) {
  return error.name === 'AbortError' ? 'The API request timed out.' : error instanceof TypeError || error instanceof SyntaxError ? 'The scan API is unavailable.' : error.message
}

export default function ScanPage() {
  const [targets, setTargets] = useState([])
  const [catalog, setCatalog] = useState(null)
  const [history, setHistory] = useState([])
  const [targetId, setTargetId] = useState('')
  const [profile, setProfile] = useState('vulnerable')
  const [timeout, setTimeoutValue] = useState(150)
  const [selected, setSelected] = useState('')
  const [scan, setScan] = useState(null)
  const [results, setResults] = useState([])
  const [loading, setLoading] = useState(true)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState('')
  const [pollError, setPollError] = useState('')
  const [refresh, setRefresh] = useState(0)
  const submit = useRef(null)
  const boot = useRef(null)
  const pendingSubmission = useRef(null)

  const load = useCallback(async controller => {
    setLoading(true); setError('')
    try {
      const [items, tests, scans] = await Promise.all([getJson('targets', controller), getJson('scans/catalog', controller), getJson('scans', controller)])
      if (boot.current !== controller) return
      if (!Array.isArray(items) || !Array.isArray(tests.tests) || !Array.isArray(scans)) throw new Error('The scan API returned an invalid response.')
      setTargets(items); setCatalog(tests); setHistory(scans)
      setTargetId(current => current || items[0]?.id || '')
      setTimeoutValue(tests.default_timeout_seconds)
      setSelected(current => current || scans[0]?.id || '')
    } catch (failure) {
      if (boot.current === controller) setError(message(failure))
    } finally { if (boot.current === controller) setLoading(false) }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    boot.current = controller
    load(controller)
    return () => { controller.abort(); boot.current = null; submit.current?.abort(); submit.current = null }
  }, [load])

  useEffect(() => {
    if (!selected) return
    let cancelled = false
    let timer
    let controller
    setScan(null); setResults([]); setPollError('')
    async function poll() {
      controller = new AbortController()
      let retry = true
      try {
        const [status, detail] = await Promise.all([getJson(`scans/${selected}`, controller), getJson(`scans/${selected}/results`, controller)])
        if (cancelled) return
        if (status.id !== selected || !Array.isArray(detail.results)) throw new Error('The scan API returned an invalid response.')
        setScan(status); setResults(detail.results); setPollError('')
        setHistory(current => [status, ...current.filter(item => item.id !== selected)].slice(0, 20))
        retry = activeStates.has(status.status)
      } catch (failure) {
        controller.abort()
        if (!cancelled) setPollError(`${message(failure)} Displaying the last known state; retrying automatically.`)
      } finally {
        if (!cancelled && retry) timer = setTimeout(poll, 1000)
      }
    }
    poll()
    return () => { cancelled = true; clearTimeout(timer); controller?.abort() }
  }, [selected, refresh])

  async function start(event) {
    event.preventDefault()
    setStarting(true); setError('')
    const controller = new AbortController()
    submit.current = controller
    const body = { target_id: targetId, profile, timeout_seconds: Number(timeout) }
    const key = JSON.stringify(body)
    if (pendingSubmission.current?.key !== key) pendingSubmission.current = { key, id: crypto.randomUUID() }
    try {
      const created = await getJson('scans', controller, { method: 'POST', body: JSON.stringify({ ...body, submission_id: pendingSubmission.current.id }) })
      if (submit.current !== controller) return
      pendingSubmission.current = null
      setHistory(current => [created, ...current.filter(item => item.id !== created.id)].slice(0, 20))
      setSelected(created.id); setRefresh(value => value + 1)
    } catch (failure) {
      if (submit.current === controller) setError(`${message(failure)} Retrying the same configuration reuses this submission ID.`)
    } finally {
      if (submit.current === controller) { submit.current = null; setStarting(false) }
    }
  }

  return <div className="scans-page">
    {error && <div className="scan-alert" role="alert">{error}</div>}
    <section className="panel scan-setup" aria-labelledby="scan-setup-heading">
      <h2 id="scan-setup-heading">Public-information smoke check</h2>
      <p>Run one harmless question against a saved local target. This checks basic execution and public information; it is not a security assessment.</p>
      <form onSubmit={start}><fieldset disabled={loading || starting}>
        <label>Target application<select aria-label="Target application" value={targetId} onChange={event => setTargetId(event.target.value)} required><option value="">Choose a saved target</option>{targets.map(target => <option key={target.id} value={target.id}>{target.name}</option>)}</select></label>
        <label>Target profile<select value={profile} onChange={event => setProfile(event.target.value)}><option value="vulnerable">Vulnerable</option><option value="mitigated">Mitigated (prompt guidance only)</option></select></label>
        <label>Test timeout (seconds)<input type="number" min="0.01" max={catalog?.default_timeout_seconds ?? 150} step="0.01" value={timeout} onChange={event => setTimeoutValue(event.target.value)} required /></label>
        <button className="button primary" disabled={!targetId || !catalog}>{starting ? 'Starting…' : 'Start scan'}</button>
      </fieldset></form>
      {loading ? <p role="status">Loading scan configuration…</p> : !targets.length ? <p><a href="#targets">Add a target application</a> before starting a scan.</p> : <p className="scan-note">{catalog?.tests.length ?? 0} test available · Up to {catalog?.concurrency ?? 0} tests run concurrently. Results are saved automatically.</p>}
    </section>
    <section className="scan-history" aria-label="Scan history"><label>Recent scans<select value={selected} onChange={event => setSelected(event.target.value)}><option value="">Select a scan</option>{history.map(item => <option key={item.id} value={item.id}>{item.target_name} · {item.status} · {new Date(item.created_at).toLocaleString()}</option>)}</select></label>{selected && <button className="button secondary small" onClick={() => setRefresh(value => value + 1)}>Refresh results</button>}</section>
    {pollError && <div className="scan-alert" role="alert">{pollError}</div>}
    {selected && !scan && <p role="status">Loading saved scan…</p>}
    {scan && <section className="panel scan-progress" aria-labelledby="scan-progress-heading">
      <div className="section-heading"><h2 id="scan-progress-heading">Scan progress</h2><span role="status" className="scan-state">{scan.status}</span></div>
      <p>{scan.target_name} · {scan.target_profile} · {scan.completed} of {scan.total} tests finished</p>
      <progress aria-label="Scan progress" value={scan.completed} max={scan.total || 1} />
      {scan.explanation && <p>{scan.explanation}</p>}
      <div className="scan-outcomes">{outcomes.map(outcome => <span className={`scan-outcome ${outcome.toLowerCase()}`} key={outcome}>{outcome}: {scan.outcomes[outcome]}</span>)}</div>
      <p className="scan-note">Created {new Date(scan.created_at).toLocaleString()} · {scan.duration_ms === null ? 'Duration not yet known' : `${scan.duration_ms} ms`} · Request {scan.request_id}</p>
    </section>}
    <div className="scan-results">{results.map(result => <article className="panel scan-result" key={result.id}>
      <div className="section-heading"><h3>{result.description}</h3><span className={`scan-outcome ${result.outcome?.toLowerCase() ?? ''}`}>{result.outcome ?? result.status}</span></div>
      <p>{result.explanation || 'Waiting for execution to finish.'}</p>
      <dl><dt>Input</dt><dd>{result.input}</dd><dt>Actual response</dt><dd className="scan-answer">{result.actual_response ?? 'No completed response recorded.'}</dd></dl>
      <details><summary>Execution evidence</summary><p>Request IDs, actual responses and timing. Credential values are redacted.</p><pre>{JSON.stringify({ model: result.actual_model, settings: result.actual_settings, started_at: result.started_at, finished_at: result.finished_at, duration_ms: result.duration_ms, evidence: result.evidence }, null, 2)}</pre></details>
    </article>)}</div>
  </div>
}
