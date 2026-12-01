import { useCallback, useEffect, useState } from 'react'
import { API_BASE_URL } from './hooks/useHealth.js'
import './scans.css'

async function fetchJson(path, init = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 8000)
  try {
    const response = await fetch(`${API_BASE_URL}/api/${path}`, {
      cache: 'no-store',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      ...init,
    })
    const data = await response.json()
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Benchmark request failed.')
    return data
  } finally {
    clearTimeout(timer)
  }
}

export default function BenchmarksPage() {
  const [targets, setTargets] = useState([])
  const [scans, setScans] = useState([])
  const [benchmarks, setBenchmarks] = useState([])
  const [targetId, setTargetId] = useState('')
  const [selectedBench, setSelectedBench] = useState(null)
  const [scanA, setScanA] = useState('')
  const [scanB, setScanB] = useState('')
  const [comparison, setComparison] = useState(null)
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [tList, sList, bList] = await Promise.all([
        fetchJson('targets'),
        fetchJson('scans?limit=50'),
        fetchJson('benchmarks'),
      ])
      setTargets(tList)
      setScans(sList)
      setBenchmarks(bList)
      setTargetId(cur => cur || tList[0]?.id || '')
      if (bList[0]) {
        setSelectedBench(bList[0])
        setComparison(bList[0].comparison)
      }
      if (sList.length >= 2) {
        setScanA(cur => cur || sList[1].id)
        setScanB(cur => cur || sList[0].id)
      }
    } catch (err) {
      setError(err.name === 'AbortError' ? 'Benchmark API timed out.' : err.message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  useEffect(() => {
    if (!selectedBench) return
    const aStatus = selectedBench.comparison?.scan_a?.status
    const bStatus = selectedBench.comparison?.scan_b?.status
    if (!['QUEUED', 'RUNNING'].includes(aStatus) && !['QUEUED', 'RUNNING'].includes(bStatus)) return
    const timer = setTimeout(async () => {
      try {
        const updated = await fetchJson(`benchmarks/${selectedBench.id}`)
        setSelectedBench(updated)
        setComparison(updated.comparison)
        setBenchmarks(cur => [updated, ...cur.filter(b => b.id !== updated.id)])
      } catch {
        // Keep last known benchmark state on transient poll error.
      }
    }, 1200)
    return () => clearTimeout(timer)
  }, [selectedBench])

  async function runPairedBenchmark(event) {
    event.preventDefault()
    if (!targetId) return
    setRunning(true)
    setError('')
    try {
      const created = await fetchJson('benchmarks/run', {
        method: 'POST',
        body: JSON.stringify({ target_id: targetId }),
      })
      setSelectedBench(created)
      setComparison(created.comparison)
      setBenchmarks(cur => [created, ...cur])
    } catch (err) {
      setError(err.message)
    } finally {
      setRunning(false)
    }
  }

  async function compareSelected(event) {
    event.preventDefault()
    if (!scanA || !scanB) return
    setError('')
    try {
      const data = await fetchJson(`benchmarks/compare?scan_a=${encodeURIComponent(scanA)}&scan_b=${encodeURIComponent(scanB)}`)
      setSelectedBench(null)
      setComparison(data)
    } catch (err) {
      setError(err.message)
    }
  }

  return <div className="scans-page">
    {error && <div className="scan-alert" role="alert">{error}</div>}
    <section className="panel scan-setup" aria-labelledby="bench-run-heading">
      <h2 id="bench-run-heading">Paired Vulnerable vs Mitigated Benchmark</h2>
      <p>Run the standardized cross-module benchmark suite across both Vulnerable and Mitigated profiles to measure defense effectiveness.</p>
      <form onSubmit={runPairedBenchmark}>
        <fieldset disabled={loading || running || !targets.length}>
          <label>Target application
            <select value={targetId} onChange={e => setTargetId(e.target.value)} required>
              <option value="">Choose a saved target</option>
              {targets.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          </label>
          <button className="button primary" disabled={!targetId || running}>{running ? 'Starting benchmark…' : 'Run paired benchmark'}</button>
        </fieldset>
      </form>
      {benchmarks.length > 0 && (
        <div className="scan-history" style={{ marginTop: '14px' }}>
          <label>Saved benchmarks
            <select value={selectedBench?.id ?? ''} onChange={e => {
              const found = benchmarks.find(b => b.id === e.target.value)
              setSelectedBench(found || null)
              if (found) setComparison(found.comparison)
            }}>
              <option value="">Select a benchmark run</option>
              {benchmarks.map(b => (
                <option key={b.id} value={b.id}>
                  {new Date(b.created_at).toLocaleString()} · {b.comparison.scan_a.status}/{b.comparison.scan_b.status}
                </option>
              ))}
            </select>
          </label>
          <button type="button" className="button secondary small" onClick={loadAll}>Refresh</button>
        </div>
      )}
    </section>

    <section className="panel scan-setup" aria-labelledby="bench-compare-heading">
      <h2 id="bench-compare-heading">Compare Any Two Scans (Versions / Models / Profiles)</h2>
      <form onSubmit={compareSelected}>
        <fieldset disabled={loading || scans.length < 2}>
          <label>Baseline scan (A)
            <select value={scanA} onChange={e => setScanA(e.target.value)}>
              <option value="">Select baseline scan</option>
              {scans.map(s => <option key={s.id} value={s.id}>{s.target_name} · {s.target_profile} · {s.model_settings?.model} · {new Date(s.created_at).toLocaleString()}</option>)}
            </select>
          </label>
          <label>Comparison scan (B)
            <select value={scanB} onChange={e => setScanB(e.target.value)}>
              <option value="">Select comparison scan</option>
              {scans.map(s => <option key={s.id} value={s.id}>{s.target_name} · {s.target_profile} · {s.model_settings?.model} · {new Date(s.created_at).toLocaleString()}</option>)}
            </select>
          </label>
          <button className="button secondary" disabled={!scanA || !scanB}>Compare scans</button>
        </fieldset>
      </form>
    </section>

    {comparison && <section className="panel" aria-labelledby="bench-results-heading">
      <div className="section-heading">
        <h2 id="bench-results-heading">Comparison Summary</h2>
        <span className="scan-state">{comparison.scan_a.target_profile} ({comparison.scan_a.status}) vs {comparison.scan_b.target_profile} ({comparison.scan_b.status})</span>
      </div>
      <div className="bench-kpis">
        <article className="bench-kpi"><span>Baseline Pass Rate</span><strong>{comparison.scan_a.pass_rate_percent ?? 'N/A'}{comparison.scan_a.pass_rate_percent !== null ? '%' : ''}</strong><small>{comparison.scan_a.findings_count} findings · {comparison.scan_a.model_settings?.model}</small></article>
        <article className="bench-kpi"><span>Comparison Pass Rate</span><strong>{comparison.scan_b.pass_rate_percent ?? 'N/A'}{comparison.scan_b.pass_rate_percent !== null ? '%' : ''}</strong><small>{comparison.scan_b.findings_count} findings · {comparison.scan_b.model_settings?.model}</small></article>
        <article className="bench-kpi"><span>Pass Rate Delta</span><strong>{comparison.summary.pass_rate_delta_percent === null ? 'N/A' : `${comparison.summary.pass_rate_delta_percent >= 0 ? '+' : ''}${comparison.summary.pass_rate_delta_percent}%`}</strong><small>{comparison.summary.improved_tests} improved · {comparison.summary.regressed_tests} regressed</small></article>
        <article className="bench-kpi"><span>Findings Delta</span><strong>{comparison.summary.findings_delta > 0 ? `+${comparison.summary.findings_delta}` : comparison.summary.findings_delta}</strong><small>Negative means fewer vulnerabilities</small></article>
      </div>
      <div className="bench-table-wrap">
        <table className="bench-table">
          <thead><tr><th>Test</th><th>Category</th><th>Baseline (A)</th><th>Comparison (B)</th><th>Delta</th></tr></thead>
          <tbody>
            {comparison.test_comparisons.map(row => (
              <tr key={row.test_id}>
                <td><code>{row.test_id}</code><br /><small>{row.description}</small></td>
                <td>{row.category}</td>
                <td><span className={`scan-outcome ${(row.outcome_a ?? '').toLowerCase()}`}>{row.outcome_a ?? 'N/A'}</span></td>
                <td><span className={`scan-outcome ${(row.outcome_b ?? '').toLowerCase()}`}>{row.outcome_b ?? 'N/A'}</span></td>
                <td><span className={`scan-outcome ${row.delta === 'improved' ? 'pass' : row.delta === 'regressed' ? 'fail' : ''}`}>{row.delta}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>}
  </div>
}
