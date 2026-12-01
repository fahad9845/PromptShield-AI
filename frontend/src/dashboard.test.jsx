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
    pass_rate: { numerator: 1, denominator: 2, percent: 50 },
    findings_total: 1,
    severity_counts: { Critical: 0, High: 0, Medium: 0, Low: 0, Unclassified: 1 },
  },
  findings: [{ id: 'finding-1', title: 'Policy override finding', severity: 'High', review_state: 'Pending' }],
  results: [{ id: 'result-1', description: 'Synthetic policy check', status: 'COMPLETED', outcome: 'FAIL' }],
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => dashboard })))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('renders persisted metrics, denominator, findings links, and navigation actions from the dashboard API', async () => {
  render(<Dashboard />)
  expect(await screen.findByText('Persisted findings')).toBeTruthy()
  expect(screen.getByText('50%')).toBeTruthy()
  expect(screen.getByText(/1 \/ 2/)).toBeTruthy()
  expect(screen.getByText('Synthetic policy check')).toBeTruthy()
  expect(screen.getByText('Policy override finding')).toBeTruthy()
  expect(screen.getByRole('link', { name: 'Start Security Scan' }).getAttribute('href')).toBe('#scans')
  expect(screen.getByRole('link', { name: 'Details' }).getAttribute('href')).toBe('#scans')
  expect(screen.getByRole('link', { name: 'Review' }).getAttribute('href')).toBe('#reviews')
  expect(fetch.mock.calls.some(([url]) => String(url).includes('/api/dashboard'))).toBe(true)
})

it('shows N/A for pass rate when there are no PASS or FAIL results', async () => {
  fetch.mockResolvedValue({
    ok: true,
    json: async () => ({
      ...dashboard,
      findings: [],
      metrics: {
        ...dashboard.metrics,
        outcomes: { PASS: 0, FAIL: 0, ERROR: 1, SKIPPED: 1, INCONCLUSIVE: 0 },
        pass_rate: { numerator: 0, denominator: 0, percent: null },
        findings_total: 0,
      },
    }),
  })
  render(<Dashboard />)
  expect(await screen.findByText('N/A')).toBeTruthy()
  expect(screen.getByText(/0 \/ 0/)).toBeTruthy()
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
