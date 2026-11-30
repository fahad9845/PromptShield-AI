import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import App, { ConnectionPanel } from './App.jsx'
import { HEALTH_URL, POLL_INTERVAL, REQUEST_TIMEOUT, useHealth } from './hooks/useHealth.js'

const healthy = { status: 'ok', database: 'connected', service: 'PromptShield AI', environment: 'test' }
const response = (data = healthy, status = 200) => ({ ok: status === 200, status, json: async () => data })
function Harness() { return <ConnectionPanel health={useHealth()} /> }
async function flush() { await act(async () => { await Promise.resolve() }) }

beforeEach(() => { vi.useFakeTimers(); window.location.hash = ''; vi.stubGlobal('fetch', vi.fn()) })
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

describe('actual health response drives the displayed connection status', () => {
  it('shows loading until the response confirms API and database health', async () => {
    let resolve
    fetch.mockReturnValue(new Promise((done) => { resolve = done }))
    render(<Harness />)
    expect(screen.getByRole('status').textContent).toContain('Checking connection')
    expect(screen.queryByText('Connected')).toBeNull()
    await act(async () => resolve(response()))
    expect(screen.getByRole('status').textContent).toContain('Connected')
    expect(fetch).toHaveBeenCalledWith(HEALTH_URL, expect.objectContaining({ cache: 'no-store' }))
  })

  it('shows offline for a failed network request, then recovers on retry', async () => {
    fetch.mockRejectedValueOnce(new TypeError('Failed to fetch')).mockResolvedValue(response())
    render(<Harness />)
    await flush()
    expect(screen.getByRole('status').textContent).toContain('Offline')
    expect(screen.getAllByText('Not verified').length).toBe(2)
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }))
    await flush()
    expect(screen.getByRole('status').textContent).toContain('Connected')
  })

  it.each([
    [response({ status: 'error', database: 'unavailable' }, 503)],
    [response({ ...healthy, database: 'unavailable' })],
    [response({ ...healthy, service: 'Another app' })],
    [response(null)],
    [{ ok: true, json: async () => { throw new SyntaxError('Invalid JSON') } }],
  ])('does not claim connected for an unhealthy or malformed response: %#', async (reply) => {
    fetch.mockResolvedValue(reply)
    render(<Harness />)
    await flush()
    expect(screen.getByRole('status').textContent).toContain('Offline')
    expect(screen.queryByText('Connected')).toBeNull()
  })

  it('times out a request that never completes', async () => {
    fetch.mockImplementation((_url, { signal }) => new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))
    }))
    render(<Harness />)
    await act(async () => { await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT) })
    expect(screen.getByRole('status').textContent).toContain('Offline')
    expect(screen.getByRole('status').textContent).toContain('5 seconds')
  })

  it('detects a stopped backend on the next poll and clears stale success', async () => {
    fetch.mockResolvedValueOnce(response()).mockRejectedValue(new TypeError('Failed to fetch'))
    render(<Harness />)
    await flush()
    expect(screen.getByRole('status').textContent).toContain('Connected')
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL) })
    expect(screen.getByRole('status').textContent).toContain('Offline')
    expect(screen.queryByText('Responding')).toBeNull()
  })

  it('aborts the pending request and stops polling on unmount', async () => {
    fetch.mockImplementation(() => new Promise(() => {}))
    const { unmount } = render(<Harness />)
    const signal = fetch.mock.calls[0][1].signal
    unmount()
    expect(signal.aborted).toBe(true)
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL * 2) })
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('opens the live dashboard and supports browser hash navigation', async () => {
    fetch.mockResolvedValue(response())
    render(<App />)
    await flush()
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Dashboard')
    await act(async () => {
      window.location.hash = '#status'
      window.dispatchEvent(new HashChangeEvent('hashchange'))
    })
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('System status')
    expect(screen.getByRole('link', { name: 'System status' }).getAttribute('aria-current')).toBe('page')
  })
})
