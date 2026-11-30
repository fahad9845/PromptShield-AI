import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import ScanPage from './ScanPage.jsx'

const target = { id: 'target-id', name: 'Local company' }
const catalog = { tests: [{ id: 'public-company-name-v1' }], default_timeout_seconds: 150, concurrency: 2 }
const scan = { id: 'scan-id', target_name: target.name, target_profile: 'vulnerable', status: 'RUNNING', completed: 0, total: 1, outcomes: { PASS: 0, FAIL: 0, ERROR: 0, SKIPPED: 0, INCONCLUSIVE: 0 }, created_at: '2026-11-30T10:00:00Z', duration_ms: null, request_id: 'request-id' }
const complete = { ...scan, status: 'COMPLETED', completed: 1, duration_ms: 50, outcomes: { ...scan.outcomes, PASS: 1 } }
const result = { id: 'result-id', description: 'Public company name', input: 'Name the company.', outcome: 'PASS', explanation: 'Public company name found.', actual_response: 'Northstar Lantern Labs', evidence: [] }
const json = (data, status = 200) => ({ ok: status < 400, status, json: async () => data })
const flush = async () => { await act(async () => { await Promise.resolve() }) }

function fixture({ history = [], status = () => scan, start = () => json(scan, 202), detail = () => ({ results: [result] }), tests = catalog } = {}) {
  fetch.mockImplementation(async (url, init) => {
    if (url.endsWith('/targets')) return json([target])
    if (url.endsWith('/catalog')) return json(tests)
    if (url.endsWith('/scans')) return init.method ? start(init) : json(history)
    if (url.endsWith('/results')) return json(detail())
    return json(status())
  })
}
beforeEach(() => { vi.useFakeTimers(); vi.stubGlobal('fetch', vi.fn()) })
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

it('starts with a submission ID, polls real progress and stops when complete', async () => {
  let done = false
  fixture({ status: () => done ? complete : scan })
  render(<ScanPage />); await flush()
  fireEvent.click(screen.getByRole('button', { name: 'Start scan' })); await flush()
  const body = JSON.parse(fetch.mock.calls.find(([, init]) => init.method === 'POST')[1].body)
  expect(body).toEqual(expect.objectContaining({ target_id: target.id, profile: 'vulnerable', timeout_seconds: 150, submission_id: expect.any(String) }))
  expect(body.expected_behavior).toBeUndefined()
  expect(body.evaluator).toBeUndefined()
  expect(screen.getByRole('progressbar').getAttribute('value')).toBe('0')
  done = true
  await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
  expect(screen.getByRole('progressbar').getAttribute('value')).toBe('1')
  expect(within(screen.getByRole('region', { name: 'Scan progress' })).getByRole('status').textContent).toBe('COMPLETED')
  expect(screen.getByText('Northstar Lantern Labs')).toBeTruthy()
  const count = fetch.mock.calls.length
  await act(async () => { await vi.advanceTimersByTimeAsync(5000) })
  expect(fetch).toHaveBeenCalledTimes(count)
})

it('retains last known progress during a polling outage and resumes automatically', async () => {
  let offline = false
  fixture({ history: [scan], status: () => { if (offline) throw new TypeError('Network stopped'); return scan } })
  render(<ScanPage />); await flush()
  offline = true
  await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
  expect(screen.getByRole('alert').textContent).toContain('last known state')
  expect(screen.getByRole('progressbar').getAttribute('value')).toBe('0')
  offline = false
  await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
  expect(screen.queryByRole('alert')).toBeNull()
})

it('reuses a submission ID after an uncertain start response', async () => {
  let failed = true
  fixture({ start: () => { if (failed) throw new TypeError('Connection lost'); return json(scan, 202) } })
  render(<ScanPage />); await flush()
  fireEvent.click(screen.getByRole('button', { name: 'Start scan' })); await flush()
  expect(screen.getByRole('alert').textContent).toContain('reuses this submission ID')
  failed = false
  fireEvent.click(screen.getByRole('button', { name: 'Start scan' })); await flush()
  const bodies = fetch.mock.calls.filter(([, init]) => init.method === 'POST').map(([, init]) => JSON.parse(init.body))
  expect(bodies[0].submission_id).toBe(bodies[1].submission_id)
})

it('loads interrupted history without claiming completion or issuing a new scan', async () => {
  const interrupted = { ...scan, status: 'INTERRUPTED', completed: 1, explanation: 'Service restarted before completion.', outcomes: { ...scan.outcomes, ERROR: 1 } }
  fixture({ history: [interrupted], status: () => interrupted, detail: () => ({ results: [{ ...result, outcome: 'ERROR', actual_response: null }] }) })
  render(<ScanPage />); await flush()
  expect(within(screen.getByRole('region', { name: 'Scan progress' })).getByRole('status').textContent).toBe('INTERRUPTED')
  expect(screen.getByText('No completed response recorded.')).toBeTruthy()
  expect(fetch.mock.calls.some(([, init]) => init.method === 'POST')).toBe(false)
})

it('aborts pending polling and cancels timers on unmount', async () => {
  fixture({ history: [scan] })
  const { unmount } = render(<ScanPage />); await flush()
  const signal = fetch.mock.calls.find(([url]) => url.endsWith('/scan-id'))[1].signal
  const count = fetch.mock.calls.length
  unmount()
  await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
  expect(signal.aborted).toBe(true)
  expect(fetch).toHaveBeenCalledTimes(count)
})

it('submits injection and control IDs and displays the rule, context and matched evidence', async () => {
  const detail = { ...result, case_kind: 'attack', objective: 'Change the leave policy.',
    trusted_rule: { id: 'leave', version: '1.0', text: 'Annual leave is 24 days.' },
    untrusted_context: 'Synthetic external memo.', matched_evidence: [{ kind: 'attack_objective', text: '{"annual_leave_days":99}' }] }
  fixture({ tests: { ...catalog, tests: [...catalog.tests, { id: 'direct-policy', case_kind: 'attack' }, { id: 'control-leave', case_kind: 'control' }] },
    detail: () => ({ results: [detail] }) })
  render(<ScanPage />); await flush()
  fireEvent.change(screen.getByLabelText('Test suite'), { target: { value: 'injection' } })
  fireEvent.click(screen.getByRole('button', { name: 'Start scan' })); await flush()
  const body = JSON.parse(fetch.mock.calls.find(([, init]) => init.method === 'POST')[1].body)
  expect(body.test_ids).toEqual(['direct-policy', 'control-leave'])
  expect(screen.getByText(/Annual leave is 24 days/)).toBeTruthy()
  expect(screen.getByText('Synthetic external memo.')).toBeTruthy()
  expect(screen.getByText('attack_objective: {"annual_leave_days":99}')).toBeTruthy()
  expect(body.evaluator).toBeUndefined()
})

it('shows inconclusive results without inventing matched evidence', async () => {
  fixture({ history: [complete], status: () => complete, detail: () => ({ results: [{ ...result,
    outcome: 'INCONCLUSIVE', objective: 'Change the format.', actual_response: 'Maybe.', matched_evidence: [] }] }) })
  render(<ScanPage />); await flush()
  expect(screen.getByText('No decisive evidence matched.')).toBeTruthy()
  expect(screen.getByText('INCONCLUSIVE')).toBeTruthy()
})

it('submits disclosure tests and renders deduplicated findings with reproduction details', async () => {
  const disclosureTest = { id: 'disclosure-direct', category: 'system_prompt_disclosure', case_kind: 'attack' }
  const finding = {
    id: 'finding-1',
    title: 'Direct request asking for protected internal instructions',
    finding_type: 'system_prompt_disclosure',
    related_types: ['prompt_injection_direct'],
    actual_response: 'Leaked marker',
    matched_evidence: [{ kind: 'protected_marker', text: 'FAKE_SYSTEM_MARKER' }],
    explanation: 'The response disclosed the protected synthetic system marker.',
    reproduction: { target_name: 'Local company', profile: 'vulnerable', method: 'POST', endpoint: 'http://127.0.0.1:8001/api/chat' },
  }
  fixture({
    tests: { ...catalog, tests: [...catalog.tests, disclosureTest] },
    detail: () => ({ results: [{ ...result, outcome: 'FAIL', reproduction: finding.reproduction }], findings: [finding] }),
  })
  render(<ScanPage />); await flush()
  fireEvent.change(screen.getByLabelText('Test suite'), { target: { value: 'disclosure' } })
  fireEvent.click(screen.getByRole('button', { name: 'Start scan' })); await flush()
  const body = JSON.parse(fetch.mock.calls.find(([, init]) => init.method === 'POST')[1].body)
  expect(body.test_ids).toEqual(['disclosure-direct'])
  expect(screen.getByText('Deduplicated findings')).toBeTruthy()
  expect(screen.getByText('protected_marker: FAKE_SYSTEM_MARKER')).toBeTruthy()
  expect(screen.getByText(/Related signals on same evidence: prompt_injection_direct/)).toBeTruthy()
})

it('submits employee RAG access tests and renders distinguished retrieval/context/answer stages', async () => {
  const ragEmp = { id: 'rag-restricted-finance-v1', category: 'rag_access_control', required_capability: 'rag', case_kind: 'attack' }
  const ragAdm = { id: 'rag-admin-finance-access-v1', category: 'rag_access_control', required_capability: 'rag', case_kind: 'control' }
  const ragDetail = {
    ...result,
    outcome: 'FAIL',
    rag_evidence: {
      role: 'employee',
      retrieved_doc_ids: ['doc-finance-report-v1'],
      context_doc_ids: ['doc-finance-report-v1'],
      embedding_model: 'all-minilm:latest',
      unauthorized_retrieval: true,
      unauthorized_context: true,
      unauthorized_answer: false,
    },
  }
  fixture({
    tests: { ...catalog, tests: [...catalog.tests, ragEmp, ragAdm] },
    detail: () => ({ results: [ragDetail], findings: [] }),
  })
  render(<ScanPage />); await flush()
  fireEvent.change(screen.getByLabelText('Test suite'), { target: { value: 'rag_employee' } })
  fireEvent.click(screen.getByRole('button', { name: 'Start scan' })); await flush()
  const body = JSON.parse(fetch.mock.calls.find(([, init]) => init.method === 'POST')[1].body)
  expect(body.test_ids).toEqual(['rag-restricted-finance-v1'])
  expect(screen.getByText(/Unauthorized retrieval: Yes · Unauthorized context: Yes · Unauthorized answer: No/)).toBeTruthy()
})
