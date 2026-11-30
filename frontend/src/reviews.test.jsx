import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import ReviewCenter from './ReviewCenter.jsx'

const findingId = 'finding-1'
const detail = {
  scan_id: 'scan-1',
  review: { finding_id: findingId, state: 'Pending', reviewed_severity: null, version: 0 },
  history: [],
  automatic: { severity: null, rule_id: null, rule_version: null, outcome: 'FAIL', evaluator_explanation: 'Observed synthetic evidence.' },
  finding: { id: findingId, title: 'Synthetic prompt override', explanation: 'A controlled test response matched its objective.', actual_response: 'Synthetic answer', matched_evidence: [{ kind: 'attack_objective', text: 'synthetic marker' }] },
}
const json = (payload, status = 200) => ({ ok: status < 400, status, json: async () => payload })

function Harness() {
  const [session, setSession] = useState(null)
  return <ReviewCenter session={session} onSessionChange={setSession} />
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (url, init = {}) => {
    if (url.endsWith('/session') && init.method === 'POST') return json({ token: 'memory-only-token', reviewer: 'reviewer.local', expires_at: 'later' })
    if (url.endsWith('/session/logout')) return { ok: true, status: 204 }
    if (url.endsWith('/findings') && !url.endsWith(findingId)) return json([{ id: findingId, title: detail.finding.title, review_state: 'Pending', created_at: 'now' }])
    if (init.method === 'PUT') return json({
      ...detail,
      review: { ...detail.review, state: 'Confirmed', version: 1 },
      history: [{ id: 'history-1', reviewer: 'reviewer.local', timestamp: 'now', version: 1, previous_values: { state: 'Pending' }, new_values: { state: 'Confirmed' }, reason: '', comment: 'Checked evidence' }],
    })
    return json(detail)
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('authenticates, records a review with optimistic versioning, and logs out', async () => {
  render(<Harness />)
  fireEvent.change(screen.getByLabelText('Local reviewer password'), { target: { value: 'local-reviewer-password' } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
  expect(await screen.findByRole('heading', { name: detail.finding.title })).toBeTruthy()
  fireEvent.change(screen.getByLabelText('Review state'), { target: { value: 'Confirmed' } })
  fireEvent.change(screen.getByLabelText('Review comment'), { target: { value: 'Checked evidence' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save review' }))
  expect(await screen.findByText('Review saved to the audit history.')).toBeTruthy()
  const update = fetch.mock.calls.find(([, init]) => init.method === 'PUT')
  expect(update[1].headers.Authorization).toBe('Bearer memory-only-token')
  expect(JSON.parse(update[1].body)).toEqual({
    expected_version: 0, state: 'Confirmed', reviewed_severity: null, reason: '', comment: 'Checked evidence',
  })
  expect(screen.getByText(/Pending → Confirmed/)).toBeTruthy()
  fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
  expect(await screen.findByRole('heading', { name: 'Reviewer sign in' })).toBeTruthy()
  expect(fetch.mock.calls.some(([url]) => String(url).endsWith('/session/logout'))).toBe(true)
})

it('keeps unavailable credentials visible as an error and does not fabricate a session', async () => {
  fetch.mockResolvedValue(json({ detail: 'Local reviewer login is not configured.' }, 503))
  render(<Harness />)
  fireEvent.change(screen.getByLabelText('Local reviewer password'), { target: { value: 'local-reviewer-password' } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
  expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Local reviewer login is not configured.')
  expect(screen.getByRole('heading', { name: 'Reviewer sign in' })).toBeTruthy()
})
