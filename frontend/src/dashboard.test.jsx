import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import Dashboard from './Dashboard.jsx'

const dashboard = {
  targets: [{ id: 'target-1', name: 'Local synthetic target' }],
  selected_target_id: 'target-1',
  selected_scan: { id: 'scan-1', status: 'COMPLETED', target_name: 'Local synthetic target' },
  history: [{ id: 'scan-1', status: 'COMPLETED', created_at: '2026-11-30T12:00:00Z' }],
  metrics: {
    selected_tests: 2,
    completed_tests: 2,
    outcomes: { PASS: 1, FAIL: 1, ERROR: 0, SKIPPED: 0, INCONCLUSIVE: 0 },
    pass_rate: { percent: 50 },
    findings_total: 1,
    severity_counts: { Critical: 0, High: 0, Medium: 0, Low: 0, Unclassified: 1 },
  },
  findings: [],
  results: [{ id: 'result-1', description: 'Synthetic policy check', status: 'COMPLETED', outcome: 'FAIL' }],
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => dashboard })))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('renders persisted metrics and navigation actions from the dashboard API', async () => {
  render(<Dashboard />)
  expect(await screen.findByText('Persisted findings')).toBeTruthy()
  expect(screen.getByText('50%')).toBeTruthy()
  expect(screen.getByText('Synthetic policy check')).toBeTruthy()
  expect(screen.getByRole('link', { name: 'Run a scan' }).getAttribute('href')).toBe('#scans')
  expect(fetch.mock.calls.some(([url]) => String(url).includes('/api/dashboard'))).toBe(true)
})

it('shows an honest empty state when the API has no persisted scan metrics', async () => {
  fetch.mockResolvedValue({ ok: true, json: async () => ({ targets: [], selected_target_id: null, selected_scan: null, history: [], metrics: null, findings: [], results: [] }) })
  render(<Dashboard />)
  expect(await screen.findByText('No saved scan data yet')).toBeTruthy()
  expect(screen.queryByText('0%')).toBeNull()
})

it('surfaces dashboard API errors instead of showing success-shaped data', async () => {
  fetch.mockResolvedValue({ ok: false, status: 503, json: async () => ({ detail: 'Database unavailable.' }) })
  render(<Dashboard />)
  expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Database unavailable.')
})
