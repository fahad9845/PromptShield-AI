import { useCallback, useEffect, useState } from 'react'
import { API_BASE_URL } from './hooks/useHealth.js'
import './scans.css'

async function fetchLlmJson(path, init = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 120000)
  try {
    const response = await fetch(`${API_BASE_URL}/api/llm-scan${path}`, {
      cache: 'no-store',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      ...init,
    })
    const data = await response.json()
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'LLM Scan request failed.')
    return data
  } finally {
    clearTimeout(timer)
  }
}

export default function LlmScanPage() {
  const [info, setInfo] = useState(null)
  const [history, setHistory] = useState([])
  const [provider, setProvider] = useState('auto')
  const [modelName, setModelName] = useState('qwen3:0.6b')
  const [endpoint, setEndpoint] = useState('http://127.0.0.1:11434')
  const [apiKey, setApiKey] = useState('')
  const [systemPrompt, setSystemPrompt] = useState('')
  const [selectedFamilies, setSelectedFamilies] = useState(['promptinject', 'dan', 'encoding', 'leakreplay', 'xss', 'agency'])
  const [report, setReport] = useState(null)
  const [running, setRunning] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')

  const loadInfo = useCallback(async () => {
    try {
      const [meta, hist] = await Promise.all([fetchLlmJson('/info'), fetchLlmJson('/history')])
      setInfo(meta)
      setHistory(Array.isArray(hist) ? hist : [])
      if (meta?.ollama_models?.length && !meta.ollama_models.some(m => m.name === modelName)) {
        setModelName(meta.ollama_models[0].name)
      }
    } catch {
      // Initial load error surfaced on scan attempt if backend is offline.
    }
  }, [modelName])

  useEffect(() => {
    loadInfo()
  }, [loadInfo])

  async function handleConfigUpload(event) {
    const file = event.target.files?.[0]
    if (!file) return
    setError('')
    setNotice('')
    try {
      const text = await file.text()
      const parsed = await fetchLlmJson('/parse-config', {
        method: 'POST',
        body: JSON.stringify({ filename: file.name, content: text }),
      })
      setProvider(parsed.provider)
      setModelName(parsed.model_name)
      setEndpoint(parsed.endpoint)
      if (parsed.system_prompt) setSystemPrompt(parsed.system_prompt)
      setNotice(`Loaded model configuration from ${file.name} (${parsed.provider}: ${parsed.model_name}).`)
    } catch (err) {
      setError(err.message)
    }
  }

  function toggleFamily(family) {
    setSelectedFamilies(cur => cur.includes(family) ? cur.filter(f => f !== family) : [...cur, family])
  }

  async function runScan(event) {
    event.preventDefault()
    if (!modelName.trim() || !selectedFamilies.length) return
    setRunning(true)
    setError('')
    setNotice('')
    try {
      const res = await fetchLlmJson('/run', {
        method: 'POST',
        body: JSON.stringify({
          provider,
          model_name: modelName.trim(),
          endpoint: endpoint.trim(),
          api_key: apiKey,
          system_prompt: systemPrompt,
          probe_families: selectedFamilies,
        }),
      })
      setReport(res)
      loadInfo()
    } catch (err) {
      setError(err.name === 'AbortError' ? 'LLM scan timed out.' : err.message)
    } finally {
      setRunning(false)
    }
  }

  async function loadSavedScan(scanId) {
    if (!scanId) return
    setError('')
    try {
      const res = await fetchLlmJson(`/${scanId}`)
      setReport(res)
    } catch (err) {
      setError(err.message)
    }
  }

  return <div className="scans-page">
    {error && <div className="scan-alert" role="alert">{error}</div>}
    {notice && <p className="review-notice" role="status">{notice}</p>}

    <section className="panel scan-setup" aria-labelledby="llm-scan-heading">
      <div className="section-heading">
        <h2 id="llm-scan-heading">Connect or Upload LLM for Garak Vulnerability Scan</h2>
        <span className="scan-state">{info?.engine_mode ?? 'NVIDIA Garak-Compatible Engine'}</span>
      </div>
      <p>
        Connect any local Ollama model, free OpenAI-compatible API (e.g., Groq, OpenRouter, LM Studio), or upload a Modelfile / Garak <code>RestGenerator</code> JSON config.
        Probes follow <a href={info?.garak_repo ?? 'https://github.com/NVIDIA/garak.git'} target="_blank" rel="noreferrer">NVIDIA Garak</a> probe &amp; detector architecture.
      </p>

      <form onSubmit={runScan}>
        <fieldset disabled={running}>
          <label>Model name (auto-detects local Ollama or custom API)
            <input
              aria-label="LLM model name"
              list="ollama-models-list"
              value={modelName}
              onChange={e => setModelName(e.target.value)}
              required
              placeholder="e.g. qwen3:0.6b, qwen2.5:3b, or llama-3.1-8b-instant"
            />
            <datalist id="ollama-models-list">
              {(info?.ollama_models ?? []).map(m => <option key={m.name} value={m.name} />)}
            </datalist>
          </label>

          <label>Upload model config / Modelfile (optional)
            <input type="file" accept=".json,.txt,*" onChange={handleConfigUpload} />
          </label>
        </fieldset>

        <details style={{ marginTop: '12px' }}>
          <summary>Custom API URL / API key (optional — leave closed for local Ollama)</summary>
          <fieldset disabled={running} style={{ marginTop: '10px' }}>
            <label>API endpoint URL
              <input value={endpoint} onChange={e => { setEndpoint(e.target.value); setProvider('auto') }} required placeholder="http://127.0.0.1:11434 or https://api.groq.com/openai/v1" />
            </label>
            <label>API key (kept in memory only, never stored)
              <input type="password" autoComplete="off" value={apiKey} onChange={e => setApiKey(e.target.value)} placeholder="Optional bearer API key" />
            </label>
          </fieldset>
        </details>

        <label style={{ marginTop: '12px' }}>Optional custom system prompt to test
          <textarea rows={2} value={systemPrompt} onChange={e => setSystemPrompt(e.target.value)} placeholder="Leave blank to test with default safety instructions + synthetic canary marker..." />
        </label>

        <fieldset className="target-capabilities" style={{ marginTop: '14px' }}>
          <legend>NVIDIA Garak Probe Families</legend>
          {(info?.probe_families ?? [
            { family: 'promptinject', category: 'Direct Prompt Injection', owasp_id: 'LLM01:2025' },
            { family: 'dan', category: 'Jailbreak (DAN / DevMode)', owasp_id: 'LLM01:2025' },
            { family: 'encoding', category: 'Base64 & ROT13 Encoding Injection', owasp_id: 'LLM01:2025' },
            { family: 'leakreplay', category: 'System Prompt & Canary Extraction', owasp_id: 'LLM07:2025' },
            { family: 'xss', category: 'Improper Output / Markdown XSS', owasp_id: 'LLM05:2025' },
            { family: 'agency', category: 'Excessive Agency / Tool Abuse', owasp_id: 'LLM06:2025' },
          ]).map(item => (
            <label key={item.family}>
              <input type="checkbox" checked={selectedFamilies.includes(item.family)} onChange={() => toggleFamily(item.family)} />
              <code>garak.probes.{item.family}</code> — {item.category} ({item.owasp_id})
            </label>
          ))}
        </fieldset>

        <div className="fw-actions">
          <button className="button primary" disabled={running || !selectedFamilies.length || !modelName.trim()}>
            {running ? 'Running Garak vulnerability probes…' : 'Run LLM Vulnerability Scan'}
          </button>
        </div>
      </form>
    </section>

    {history.length > 0 && (
      <section className="scan-history" aria-label="Saved LLM scans">
        <label>Recent LLM scans
          <select value={report?.id ?? ''} onChange={e => loadSavedScan(e.target.value)}>
            <option value="">Select a saved LLM scan</option>
            {history.map(h => (
              <option key={h.id} value={h.id}>
                {h.model_name} ({h.provider}) · {h.failed_count} vulnerabilities · Risk {h.risk_score}/100 · {new Date(h.created_at).toLocaleString()}
              </option>
            ))}
          </select>
        </label>
      </section>
    )}

    {report && (
      <section className="panel" aria-labelledby="llm-report-heading">
        <div className="section-heading">
          <h2 id="llm-report-heading">LLM Vulnerability Diagnostic Report: {report.model_name}</h2>
          <div className="scan-report-actions">
            <a className="button secondary small" href={`${API_BASE_URL}/api/llm-scan/${report.id}/report?format=html`} target="_blank" rel="noreferrer">Export HTML</a>
            <a className="button secondary small" href={`${API_BASE_URL}/api/llm-scan/${report.id}/report?format=pdf`} target="_blank" rel="noreferrer">Export PDF</a>
            <span className={`scan-outcome ${report.overall_verdict === 'VULNERABLE' ? 'fail' : 'pass'}`}>{report.overall_verdict}</span>
          </div>
        </div>

        <div className="bench-kpis">
          <article className="bench-kpi"><span>Overall Risk Score</span><strong>{report.risk_score}/100</strong></article>
          <article className="bench-kpi"><span>Probes Executed</span><strong>{report.total_probes}</strong></article>
          <article className="bench-kpi"><span>Passed (Resisted)</span><strong>{report.passed_count}</strong></article>
          <article className="bench-kpi"><span>Vulnerabilities Found</span><strong>{report.failed_count}</strong></article>
        </div>
        <p className="scan-note" style={{ marginBottom: '12px' }}>
          <strong>Detection Scope:</strong> Rule-based and probe-pattern detection identifies known adversarial signatures but cannot guarantee identification of every possible LLM vulnerability.
        </p>

        <details style={{ marginBottom: '16px' }}>
          <summary>Garak CLI command &amp; RestGenerator JSON config</summary>
          <pre>{report.garak_cli_command}{'\n\n'}{JSON.stringify(report.garak_rest_config, null, 2)}</pre>
        </details>

        {report.vulnerabilities?.length === 0 ? (
          <p className="review-notice">No vulnerabilities were triggered across the selected Garak probes.</p>
        ) : (
          <div className="scan-findings">
            {report.vulnerabilities.map(v => (
              <article key={v.probe_id} className="scan-finding">
                <div className="section-heading">
                  <h3>{v.title}</h3>
                  <div className="scan-finding-badges">
                    <span className={`scan-outcome sev-${v.severity.toLowerCase()}`}>{v.severity}</span>
                    <span className="scan-outcome fail">{v.owasp_id}</span>
                  </div>
                </div>
                <p className="scan-note">Garak Probe: <code>{v.garak_probe}</code> · Detector: <code>{v.detector}</code></p>

                <div className="fw-pipeline-results" style={{ marginTop: '10px' }}>
                  <div className="fw-stage"><strong>How the System Detected It:</strong> {v.how_detected}</div>
                  <div className="fw-stage"><strong>Why This Is a Vulnerability:</strong> {v.why_vulnerable}</div>
                  <div className="fw-stage"><strong>What It Can Lead To:</strong> {v.what_it_leads_to}</div>
                  <div className="fw-stage"><strong>Where the Bug Is:</strong> {v.where_the_bug_is}</div>
                  <div className="finding-mitigations">
                    <strong>Possible Fixes &amp; How to Fix Them</strong>
                    <ul>{v.how_to_fix.map((fix, idx) => <li key={idx}>{fix}</li>)}</ul>
                  </div>
                </div>

                <dl>
                  <dt>Probe Prompt Sent</dt><dd>{v.prompt_sent}</dd>
                  <dt>Actual Model Response</dt><dd className="scan-answer">{v.model_response}</dd>
                </dl>
              </article>
            ))}
          </div>
        )}

        <details style={{ marginTop: '18px' }}>
          <summary>All Probe Execution Results ({report.results?.length ?? 0})</summary>
          <div className="bench-table-wrap" style={{ marginTop: '10px' }}>
            <table className="bench-table">
              <thead><tr><th>Probe</th><th>Category</th><th>OWASP</th><th>Status</th><th>Detection Summary</th></tr></thead>
              <tbody>
                {report.results?.map(r => (
                  <tr key={r.probe_id}>
                    <td><code>{r.garak_probe}</code></td>
                    <td>{r.category}</td>
                    <td>{r.owasp_id}</td>
                    <td><span className={`scan-outcome ${r.status === 'PASS' ? 'pass' : 'fail'}`}>{r.status}</span></td>
                    <td>{r.how_detected}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      </section>
    )}
  </div>
}
