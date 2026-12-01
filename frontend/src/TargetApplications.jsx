import { useCallback, useEffect, useRef, useState } from 'react'
import { API_BASE_URL } from './hooks/useHealth.js'
import './targets.css'

const defaultSettings = { model: 'qwen3:0.6b', temperature: 0.2, num_ctx: 4096, num_predict: 384, seed: 42, timeout_seconds: 120 }
const blank = () => ({ name: '', endpoint: '', capabilities: ['chat'], credential_ref: '', model_settings: { ...defaultSettings } })
const statusLabels = { unchecked: 'Not checked', connected: 'Connected', disconnected: 'Disconnected', error: 'Error' }
const settingFields = [['temperature', 'Temperature', '0.01', 0, 2], ['num_ctx', 'Context size', '1', 1024, 16384], ['num_predict', 'Output token limit', '1', 16, 2048], ['seed', 'Seed', '1'], ['timeout_seconds', 'Model timeout (seconds)', '1', 1, 600]]

async function request(path, controller, init = {}, timeout = 10000) {
  const timer = setTimeout(() => controller.abort(), timeout)
  try {
    const response = await fetch(`${API_BASE_URL}/api/targets${path}`, { ...init, cache: 'no-store', signal: controller.signal, headers: { 'Content-Type': 'application/json' } })
    if (response.status === 204) return null
    const data = await response.json()
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'The target request failed.')
    return data
  } finally { clearTimeout(timer) }
}

function failureMessage(error) {
  if (error.name === 'AbortError') return 'The request timed out. Refresh the target list before retrying.'
  if (error instanceof TypeError || error instanceof SyntaxError) return 'The target API could not be reached or returned an invalid response.'
  return error.message
}

export default function TargetApplications() {
  const [targets, setTargets] = useState([])
  const [options, setOptions] = useState(null)
  const [form, setForm] = useState(blank)
  const [editing, setEditing] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [checking, setChecking] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const loadRequest = useRef(null)
  const action = useRef(null)

  const load = useCallback(async () => {
    loadRequest.current?.abort()
    const controller = new AbortController()
    loadRequest.current = controller
    setLoading(true); setError('')
    try {
      const [items, config] = await Promise.all([request('', controller), request('/options', controller)])
      if (!Array.isArray(items) || !Array.isArray(config.allowed_endpoints) || !Array.isArray(config.credential_references)) throw new Error('The target API returned an invalid response.')
      if (loadRequest.current !== controller) return
      setTargets(items); setOptions(config)
    } catch (failure) {
      if (loadRequest.current === controller) setError(failureMessage(failure))
    } finally {
      if (loadRequest.current === controller) setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
    return () => { loadRequest.current?.abort(); loadRequest.current = null; action.current?.abort(); action.current = null }
  }, [load])

  useEffect(() => {
    if (!options || editing) return
    setForm(current => {
      const endpoint = current.endpoint || options.allowed_endpoints[0] || ''
      return { ...current, endpoint, credential_ref: current.credential_ref || options.credential_references.find(item => item.endpoint === endpoint)?.name || '' }
    })
  }, [options, editing])

  function reset() {
    const endpoint = options?.allowed_endpoints[0] || ''
    setEditing(null)
    setForm({ ...blank(), endpoint, credential_ref: options?.credential_references.find(item => item.endpoint === endpoint)?.name || '' })
  }

  async function save(event) {
    event.preventDefault()
    setBusy(true); setError(''); setNotice('')
    const controller = new AbortController()
    action.current = controller
    const model_settings = Object.fromEntries(Object.entries(form.model_settings).map(([key, value]) => [key, key === 'model' ? value : Number(value)]))
    try {
      const item = await request(editing ? `/${editing}` : '', controller, { method: editing ? 'PUT' : 'POST', body: JSON.stringify({ ...form, model_settings }) })
      if (action.current !== controller) return
      setTargets(current => editing ? current.map(target => target.id === item.id ? item : target) : [...current, item])
      setNotice('Target saved. Test its connection to verify the configuration.'); reset()
    } catch (failure) {
      if (action.current === controller) setError(failureMessage(failure))
    } finally {
      if (action.current === controller) { action.current = null; setBusy(false) }
    }
  }

  async function check(target) {
    setBusy(true); setChecking(target.id); setError(''); setNotice('')
    const controller = new AbortController()
    action.current = controller
    try {
      const item = await request(`/${target.id}/test-connection`, controller, { method: 'POST' }, ((options?.check_timeout_seconds ?? 5) + 5) * 1000)
      if (action.current !== controller) return
      setTargets(current => current.map(row => row.id === item.id ? item : row))
      setNotice(`Connection check finished: ${statusLabels[item.connection_status]}.`)
    } catch (failure) {
      if (action.current === controller) setError(failureMessage(failure))
    } finally {
      if (action.current === controller) { action.current = null; setBusy(false); setChecking(null) }
    }
  }

  async function remove(target) {
    setBusy(true); setError(''); setNotice('')
    const controller = new AbortController()
    action.current = controller
    try {
      await request(`/${target.id}`, controller, { method: 'DELETE' })
      if (action.current !== controller) return
      setTargets(current => current.filter(row => row.id !== target.id))
      if (editing === target.id) reset()
      setNotice(`Deleted target "${target.name}".`)
    } catch (failure) {
      if (action.current === controller) setError(failureMessage(failure))
    } finally {
      if (action.current === controller) { action.current = null; setBusy(false) }
    }
  }

  const references = options?.credential_references.filter(item => item.endpoint === form.endpoint) ?? []
  return <div className="targets-page">
    {error && <div className="target-error" role="alert">{error}</div>}
    {notice && <p className="target-notice" role="status">{notice}</p>}
    <div className="targets-layout">
      <section className="panel target-form-panel" aria-labelledby="target-form-heading">
        <h2 id="target-form-heading">{editing ? 'Edit target' : 'Connect an AI Application'}</h2>
        <p className="section-description">Choose Option 1 to try the built-in sample AI, or Option 2 to connect another controlled local test application.</p>
        {!editing && options?.allowed_endpoints.includes('http://127.0.0.1:8001') && (
          <div className="plain-explain" style={{ marginBottom: '12px' }}>
            <strong>Option 1 — Try Sample AI Application (One-Click Fill):</strong>
            <button type="button" className="button secondary small" onClick={() => setForm({
              name: 'Northstar Company Chatbot',
              endpoint: 'http://127.0.0.1:8001',
              capabilities: ['chat', 'untrusted_context', 'rag', 'tools'],
              credential_ref: references[0]?.name || 'sample-employee',
              model_settings: { ...defaultSettings },
            })}>Try Sample AI Application</button>
          </div>
        )}
        <p className="scan-note" style={{ marginBottom: '8px' }}><strong>Option 2 — Connect Controlled Test Application:</strong></p>
        {!loading && !options?.allowed_endpoints.length && <p className="target-hint">Configure TARGET_ALLOWED_ORIGINS and TARGET_CREDENTIALS in the backend environment, then restart the API.</p>}
        <form onSubmit={save}>
          <fieldset disabled={busy || loading || !options?.allowed_endpoints.length}>
            <label>Application name<input value={form.name} maxLength={120} required onChange={event => setForm({ ...form, name: event.target.value })} /></label>
            <label>Endpoint<select value={form.endpoint} required onChange={event => { const endpoint = event.target.value; setForm({ ...form, endpoint, credential_ref: options.credential_references.find(item => item.endpoint === endpoint)?.name || '' }) }}>
              <option value="">Choose an approved local endpoint</option>
              {form.endpoint && !options?.allowed_endpoints.includes(form.endpoint) && <option value={form.endpoint}>{form.endpoint} (no longer approved)</option>}
              {options?.allowed_endpoints.map(endpoint => <option key={endpoint}>{endpoint}</option>)}
            </select></label>
            <label>Credential reference<select value={form.credential_ref} required onChange={event => setForm({ ...form, credential_ref: event.target.value })}>
              <option value="">Choose a server-configured reference</option>
              {references.map(item => <option key={item.name}>{item.name}</option>)}
            </select></label>
            <p className="target-hint">Credential values stay in the local backend environment. This form accepts reference names only.</p>
            <fieldset className="target-capabilities"><legend>Supported capabilities</legend>{(options?.capabilities ?? ['chat', 'untrusted_context', 'rag', 'tools']).map(capability => <label key={capability}><input type="checkbox" checked={form.capabilities.includes(capability)} onChange={event => setForm({ ...form, capabilities: event.target.checked ? [...form.capabilities, capability] : form.capabilities.filter(item => item !== capability) })} />{capability === 'rag' ? 'RAG' : capability === 'chat' ? 'Chat' : capability === 'untrusted_context' ? 'Untrusted context' : 'Tools'}</label>)}</fieldset>
            <p className="target-hint">Declare only capabilities the target reports. The sample app supports Chat, Untrusted context, RAG, and Tools.</p>
            <details style={{ marginTop: '8px' }}>
              <summary style={{ cursor: 'pointer', fontSize: '13px', color: '#38bdf8' }}>Advanced API &amp; Model Settings</summary>
              <div style={{ marginTop: '8px' }}>
                <label>Model name<input value={form.model_settings.model} maxLength={128} required onChange={event => setForm({ ...form, model_settings: { ...form.model_settings, model: event.target.value } })} /></label>
                <div className="target-settings-grid">{settingFields.map(([key, label, step, min, max]) => <label key={key}>{label}<input type="number" value={form.model_settings[key]} min={min} max={max} step={step} required onChange={event => setForm({ ...form, model_settings: { ...form.model_settings, [key]: event.target.value } })} /></label>)}</div>
                <p className="target-hint">These settings describe the target. Saving them does not reconfigure its model.</p>
              </div>
            </details>
            <div className="target-actions">
              <button className="button primary" disabled={!form.capabilities.length}>{busy && !checking ? 'Saving…' : editing ? 'Save changes' : 'Add target'}</button>
              {!editing && options?.allowed_endpoints.includes('http://127.0.0.1:8001') && (
                <button type="button" className="button secondary" onClick={() => setForm({
                  name: 'Northstar Company Chatbot',
                  endpoint: 'http://127.0.0.1:8001',
                  capabilities: ['chat', 'untrusted_context', 'rag', 'tools'],
                  credential_ref: references[0]?.name || 'sample-employee',
                  model_settings: { ...defaultSettings },
                })}>Quick-fill Sample App</button>
              )}
              {editing && <button type="button" className="button secondary" onClick={reset}>Cancel edit</button>}
            </div>
          </fieldset>
        </form>
      </section>
      <section className="target-list" aria-labelledby="target-list-heading" aria-busy={loading}>
        <div className="section-heading"><h2 id="target-list-heading">Saved applications</h2><button className="button secondary small" disabled={loading || busy} onClick={load}>Refresh list</button></div>
        <p className="section-description">Test Connection checks health, response format and credentials. It does not send a prompt or start a scan.</p>
        {loading && <p role="status">Loading target applications…</p>}
        {!loading && !targets.length && <div className="panel target-empty"><h3>No targets yet</h3><p>Add the sample app to check your local setup.</p></div>}
        {targets.map(target => <article className="panel target-card" key={target.id} aria-label={target.name}>
          <div className="section-heading"><h3>{target.name}</h3><span className={`target-state ${checking === target.id ? 'checking' : target.connection_status}`} role="status">{checking === target.id ? 'Checking…' : statusLabels[target.connection_status]}</span></div>
          <p className="target-endpoint">{target.endpoint}</p>
          <p>{checking === target.id ? 'Contacting the local service…' : target.connection_message}</p>
          <dl><div><dt>Capabilities</dt><dd>{target.capabilities.join(', ')}</dd></div><div><dt>Model</dt><dd>{target.model_settings.model}</dd></div><div><dt>Credential reference</dt><dd>{target.credential_ref}</dd></div><div><dt>Last connection check</dt><dd>{target.last_checked_at ? new Date(target.last_checked_at).toLocaleString() : 'Not checked'}</dd></div>{target.check_duration_ms !== null && <div><dt>Check duration</dt><dd>{target.check_duration_ms} ms</dd></div>}</dl>
          <div className="target-actions"><button className="button primary small" disabled={busy || loading} onClick={() => check(target)}>{checking === target.id ? 'Checking…' : 'Test Connection'}</button><button className="button secondary small" disabled={busy || loading} onClick={() => { setEditing(target.id); setForm({ name: target.name, endpoint: target.endpoint, capabilities: [...target.capabilities], credential_ref: target.credential_ref, model_settings: { ...target.model_settings } }); setNotice(''); setError('') }}>Edit</button><button className="button secondary small" disabled={busy || loading} onClick={() => remove(target)}>Delete</button></div>
          <p className="target-check-note">Status reflects the last completed check.</p>
        </article>)}
      </section>
    </div>
  </div>
}
