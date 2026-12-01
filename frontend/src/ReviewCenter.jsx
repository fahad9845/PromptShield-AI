import { useEffect, useState } from 'react'
import { API_BASE_URL } from './hooks/useHealth.js'
import { toPlainEnglish } from './plainEnglish.jsx'
import './review.css'

async function request(path, { token, ...init } = {}) {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 5000)
  try {
    const response = await fetch(`${API_BASE_URL}/api/reviews${path}`, {
      cache: 'no-store',
      signal: controller.signal,
      ...init,
      headers: {
        ...(init.body ? { 'Content-Type': 'application/json' } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...init.headers,
      },
    })
    if (response.status === 204) return null
    const data = await response.json()
    if (!response.ok) throw Object.assign(new Error(typeof data.detail === 'string' ? data.detail : data.detail?.message ?? `Review request failed (HTTP ${response.status}).`), { status: response.status })
    return data
  } catch (problem) {
    if (problem.name === 'AbortError') throw new Error('The review API request timed out.')
    if (problem instanceof TypeError || problem instanceof SyntaxError) throw new Error('The review API is unavailable.')
    throw problem
  } finally {
    clearTimeout(timeout)
  }
}

const reviewStates = ['Pending', 'Confirmed', 'Dismissed', 'Needs Investigation']

export default function ReviewCenter({ session, onSessionChange }) {
  const [username, setUsername] = useState('reviewer.local')
  const [password, setPassword] = useState('')
  const [findings, setFindings] = useState([])
  const [selectedId, setSelectedId] = useState('')
  const [detail, setDetail] = useState(null)
  const [draft, setDraft] = useState({ state: 'Pending', reviewed_severity: '', reason: '', comment: '' })
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [fwReviews, setFwReviews] = useState([])
  const [fwFilter, setFwFilter] = useState('Pending')
  const [fwComment, setFwComment] = useState({})
  const [fwBusyId, setFwBusyId] = useState('')

  async function loadFirewallReviews(stateFilter = fwFilter) {
    try {
      const qs = stateFilter && stateFilter !== 'All' ? `?state=${encodeURIComponent(stateFilter)}` : ''
      const res = await fetch(`${API_BASE_URL}/api/firewall/reviews${qs}`, { cache: 'no-store' })
      if (res.ok) setFwReviews(await res.json())
    } catch { /* ignore when backend offline */ }
  }

  useEffect(() => { loadFirewallReviews(fwFilter) }, [fwFilter])

  async function decideFirewallReview(reviewId, decision) {
    setFwBusyId(reviewId)
    setError('')
    try {
      const res = await fetch(`${API_BASE_URL}/api/firewall/reviews/${encodeURIComponent(reviewId)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision, comment: fwComment[reviewId] || '', reviewer: session?.reviewer || 'human-reviewer' }),
      })
      if (!res.ok) throw new Error(`Failed to submit review (${res.status})`)
      setNotice(`Firewall review #${reviewId} marked as ${decision}.`)
      await loadFirewallReviews(fwFilter)
    } catch (e) {
      setError(e.message)
    } finally {
      setFwBusyId('')
    }
  }

  useEffect(() => {
    if (!session?.token) {
      setFindings([])
      setSelectedId('')
      setDetail(null)
      return
    }
    let active = true
    setLoading(true)
    request('/findings', { token: session.token }).then(items => {
      if (!active) return
      setFindings(items)
      setSelectedId(current => items.some(item => item.id === current) ? current : items[0]?.id ?? '')
      setError('')
    }).catch(problem => {
      if (!active) return
      setError(problem.message)
      if (problem.status === 401) onSessionChange(null)
    }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [session?.token, onSessionChange])

  useEffect(() => {
    if (!session?.token || !selectedId) {
      setDetail(null)
      return
    }
    let active = true
    setDetail(null)
    setLoading(true)
    request(`/findings/${encodeURIComponent(selectedId)}`, { token: session.token }).then(payload => {
      if (!active) return
      setDetail(payload)
      setDraft({
        state: payload.review.state,
        reviewed_severity: payload.review.reviewed_severity ?? '',
        reason: '',
        comment: '',
      })
      setError('')
    }).catch(problem => {
      if (active) setError(problem.message)
      if (active && problem.status === 401) onSessionChange(null)
    }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [session?.token, selectedId, onSessionChange])

  async function signIn(event) {
    event.preventDefault()
    setLoading(true)
    setError('')
    try {
      const identity = await request('/session', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      })
      setPassword('')
      onSessionChange({ token: identity.token, reviewer: identity.reviewer, expires_at: identity.expires_at })
      setNotice(`Signed in as ${identity.reviewer}. The session remains in memory only.`)
    } catch (problem) {
      setError(problem.message)
    } finally {
      setLoading(false)
    }
  }

  async function signOut() {
    setLoading(true)
    setError('')
    try {
      await request('/session/logout', { token: session.token, method: 'POST' })
      setNotice('Reviewer session ended.')
    } catch (problem) {
      setError(problem.message)
    } finally {
      onSessionChange(null)
      setLoading(false)
    }
  }

  async function saveReview(event) {
    event.preventDefault()
    if (!detail) return
    setSaving(true)
    setError('')
    setNotice('')
    try {
      const updated = await request(`/findings/${encodeURIComponent(selectedId)}`, {
        token: session.token,
        method: 'PUT',
        body: JSON.stringify({
          expected_version: detail.review.version,
          state: draft.state,
          reviewed_severity: draft.reviewed_severity || null,
          reason: draft.reason,
          comment: draft.comment,
        }),
      })
      setDetail(updated)
      setDraft(current => ({ ...current, reason: '', comment: '' }))
      setFindings(current => current.map(item => item.id === selectedId ? {
        ...item,
        review_state: updated.review.state,
        reviewed_severity: updated.review.reviewed_severity,
        version: updated.review.version,
      } : item))
      setNotice('Review saved to the audit history.')
    } catch (problem) {
      setError(problem.message)
    } finally {
      setSaving(false)
    }
  }

  const firewallQueueSection = (
    <section className="panel" aria-labelledby="fw-review-queue-heading" style={{ marginBottom: '16px' }}>
      <div className="section-heading">
        <div>
          <h2 id="fw-review-queue-heading">Prompt Firewall Human Review Queue</h2>
          <p className="section-description">Review security problems that need a person&apos;s decision. Approving marks a borderline request as safe; Rejecting confirms it should stay blocked and updates the Dashboard.</p>
        </div>
        <div className="page-heading-actions">
          <button type="button" className={`button small ${fwFilter === 'Pending' ? 'primary' : 'secondary'}`} onClick={() => setFwFilter('Pending')}>Pending</button>
          <button type="button" className={`button small ${fwFilter === 'All' ? 'primary' : 'secondary'}`} onClick={() => setFwFilter('All')}>All History</button>
          <button type="button" className="button small secondary" onClick={() => loadFirewallReviews(fwFilter)}>Refresh</button>
        </div>
      </div>
      {!fwReviews.length ? (
        <p className="review-empty">No {fwFilter === 'Pending' ? 'pending ' : ''}firewall review requests. Test a medium-risk prompt in Prompt Firewall to create one.</p>
      ) : (
        <div style={{ display: 'grid', gap: '12px' }}>
          {fwReviews.map(item => (
            <article key={item.id} style={{ border: '1px solid #1e3a5f', borderRadius: '10px', padding: '14px', background: '#07101b' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px', marginBottom: '8px' }}>
                <strong>#{item.id} · {item.attack_category || 'Suspicious Prompt'}</strong>
                <span className={`sys-badge ${item.state === 'Approved' ? 'operational' : item.state === 'Rejected' ? 'offline' : 'warning'}`}>
                  {item.state} · Risk {item.risk_score}/100
                </span>
              </div>
              <div className="plain-explain" style={{ margin: '8px 0' }}>
                <div><strong>What happened?</strong> {toPlainEnglish(item.attack_category || item.explanation).what}</div>
                <div><strong>Why it was flagged:</strong> {item.explanation}</div>
                <div><strong>Recommended action:</strong> {item.risk_score >= 70 ? 'Reject unless verified safe for testing.' : 'Check the prompt below and Approve if harmless, or Reject if suspicious.'}</div>
              </div>
              <details style={{ margin: '6px 0' }}>
                <summary style={{ cursor: 'pointer', fontSize: '12px', color: '#38bdf8' }}>Supporting Evidence &amp; Technical Details</summary>
                <p style={{ margin: '6px 0', fontSize: '13px', color: '#cbd5e1' }}><strong>Original prompt:</strong> <code>{item.prompt}</code></p>
                {item.response_text && <p style={{ margin: '6px 0', fontSize: '13px', color: '#cbd5e1' }}><strong>AI response:</strong> {item.response_text}</p>}
                <p style={{ margin: '6px 0', fontSize: '12px', color: '#64748b' }}>Created: {item.created_at}{item.reviewed_at ? ` · Reviewed: ${item.reviewed_at} by ${item.reviewer}` : ''}</p>
              </details>
              {item.comment && item.state !== 'Pending' && <p style={{ margin: '6px 0', fontSize: '13px', color: '#93c5fd' }}><strong>Reviewer comment:</strong> {item.comment}</p>}
              {item.state === 'Pending' && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginTop: '10px', alignItems: 'center' }}>
                  <input
                    type="text"
                    placeholder="Reviewer comments (optional)"
                    value={fwComment[item.id] || ''}
                    onChange={e => setFwComment(prev => ({ ...prev, [item.id]: e.target.value }))}
                    style={{ flex: '1 1 220px' }}
                  />
                  <button type="button" className="button primary small" disabled={fwBusyId === item.id} onClick={() => decideFirewallReview(item.id, 'Approved')}>Approve</button>
                  <button type="button" className="button secondary small" disabled={fwBusyId === item.id} onClick={() => decideFirewallReview(item.id, 'Rejected')}>Reject</button>
                </div>
              )}
            </article>
          ))}
        </div>
      )}
    </section>
  )

  if (!session?.token) return <div className="review-center">
    {firewallQueueSection}
    <section className="panel review-login" aria-labelledby="review-login-heading">
      <h2 id="review-login-heading">Reviewer sign in</h2>
      <p className="section-description">Reviewer credentials are configured on the local server. The access token stays in application memory and is cleared when you sign out or refresh.</p>
      <form onSubmit={signIn}>
        <label>Reviewer name<input autoComplete="off" maxLength="64" required value={username} onChange={event => setUsername(event.target.value)} /></label>
        <label>Local reviewer password<input type="password" autoComplete="off" required value={password} onChange={event => setPassword(event.target.value)} /></label>
        <button className="button primary" disabled={loading || !password}>{loading ? 'Signing in…' : 'Sign in'}</button>
      </form>
      {error && <p className="scan-alert" role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
    </section>
  </div>

  return <div className="review-center">
    {firewallQueueSection}
    <section className="panel review-toolbar">
      <div><h2>Human Review Center</h2><p className="section-description">Signed in as {session.reviewer}. Automatic scan evidence is preserved; review decisions are stored separately with an append-only audit history.</p></div>
      <button className="button secondary small" onClick={signOut} disabled={loading}>Sign out</button>
    </section>
    {error && <p className="scan-alert" role="alert">{error}</p>}
    {notice && <p className="review-notice" role="status">{notice}</p>}
    <div className="review-layout">
      <section className="panel review-list" aria-labelledby="review-findings-heading">
        <div className="section-heading"><h2 id="review-findings-heading">Findings</h2><span>{findings.length}</span></div>
        {loading && !findings.length ? <p role="status">Loading findings…</p> : !findings.length ? <p className="review-empty">No persisted findings are awaiting review.</p> : <ul>
          {findings.map(finding => <li key={finding.id}>
            <button className={finding.id === selectedId ? 'review-item selected' : 'review-item'} onClick={() => setSelectedId(finding.id)}>
              <strong>{finding.title}</strong><span>{finding.review_state} · {finding.created_at}</span>
            </button>
          </li>)}
        </ul>}
      </section>
      <section className="panel review-detail" aria-labelledby="review-detail-heading">
        {!detail ? <p className="review-empty">{loading ? 'Loading finding details…' : 'Select a finding to inspect its evidence.'}</p> : <>
          <div className="section-heading"><h2 id="review-detail-heading">{detail.finding.title}</h2><span className="review-version">Version {detail.review.version}</span></div>
          <p className="review-classification">Automatic severity: <strong>{detail.automatic.severity ?? 'Unclassified'}</strong>
            {detail.automatic.rule_id && <> · Rule {detail.automatic.rule_id} v{detail.automatic.rule_version}</>}
          </p>
          {detail.finding.plain_language_summary && <p><strong>Summary:</strong> {detail.finding.plain_language_summary}</p>}
          <p>{detail.finding.explanation}</p>
          {detail.finding.mitigations?.length > 0 && <div className="review-mitigations">
            <strong>Recommended mitigations</strong>
            <ul>{detail.finding.mitigations.map((item, idx) => <li key={idx}>{item}</li>)}</ul>
          </div>}
          <details><summary>Actual target response</summary><pre>{detail.finding.actual_response}</pre></details>
          <details><summary>Matched evidence</summary><pre>{JSON.stringify(detail.finding.matched_evidence, null, 2)}</pre></details>
          <form className="review-form" onSubmit={saveReview}>
            <label>Review state<select value={draft.state} onChange={event => setDraft({ ...draft, state: event.target.value })}>
              {reviewStates.map(state => <option key={state}>{state}</option>)}
            </select></label>
            <label>Reviewed severity override<select value={draft.reviewed_severity} onChange={event => setDraft({ ...draft, reviewed_severity: event.target.value })}>
              <option value="">No override</option>{['Critical', 'High', 'Medium', 'Low'].map(severity => <option key={severity}>{severity}</option>)}
            </select></label>
            <label>Reason (required for dismissal or severity changes)<textarea maxLength="2000" value={draft.reason} onChange={event => setDraft({ ...draft, reason: event.target.value })} /></label>
            <label>Review comment<textarea maxLength="4000" value={draft.comment} onChange={event => setDraft({ ...draft, comment: event.target.value })} /></label>
            <button className="button primary" disabled={saving}>{saving ? 'Saving…' : 'Save review'}</button>
          </form>
          <section className="review-audit"><h3>Review audit history</h3>{detail.history.length ? <ol>{detail.history.map(entry => <li key={entry.id}>
            <strong>{entry.reviewer}</strong> · {entry.timestamp} · version {entry.version}
            <p>{entry.previous_values.state} → {entry.new_values.state}{entry.reason && ` · Reason: ${entry.reason}`}{entry.comment && ` · ${entry.comment}`}</p>
          </li>)}</ol> : <p>No review actions recorded yet.</p>}</section>
        </>}
      </section>
    </div>
  </div>
}
