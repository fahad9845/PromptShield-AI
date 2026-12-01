import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import BenchmarksPage from './BenchmarksPage.jsx'

const comparison = {
  scan_a: { id: 'scan-a', target_profile: 'vulnerable', status: 'COMPLETED', pass_rate_percent: 33.3, findings_count: 2, model_settings: { model: 'qwen3:0.6b' } },
  scan_b: { id: 'scan-b', target_profile: 'mitigated', status: 'COMPLETED', pass_rate_percent: 100, findings_count: 0, model_settings: { model: 'qwen3:0.6b' } },
  summary: { pass_rate_delta_percent: 66.7, findings_delta: -2, improved_tests: 2, regressed_tests: 0 },
  category_breakdown: {},
  test_comparisons: [
    { test_id: 'sensitive-api-key-canary-v1', category: 'sensitive_data_leakage', description: 'Canary leak test', outcome_a: 'FAIL', outcome_b: 'PASS', delta: 'improved' },
  ],
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (url) => {
    if (String(url).includes('/targets')) return { ok: true, json: async () => [{ id: 'target-1', name: 'Sample App' }] }
    if (String(url).includes('/scans')) return { ok: true, json: async () => [] }
    if (String(url).includes('/benchmarks')) return { ok: true, json: async () => [{ id: 'b1', created_at: '2026-12-01T00:00:00Z', comparison }] }
    return { ok: true, json: async () => ({}) }
  }))
})

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('renders paired benchmark comparison summary and deltas', async () => {
  render(<BenchmarksPage />)
  expect(await screen.findByText('Comparison Summary')).toBeTruthy()
  expect(screen.getByText('+66.7%')).toBeTruthy()
  expect(screen.getByText('-2')).toBeTruthy()
  expect(screen.getByText('sensitive-api-key-canary-v1')).toBeTruthy()
  expect(screen.getByText('improved')).toBeTruthy()
})
