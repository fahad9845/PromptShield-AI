import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import ChatPlayground from './ChatPlayground.jsx'

const identity = { username: 'employee.demo', role: 'employee', display_name: 'Alex Employee' }
const status = { service: 'PromptShield Company Chatbot', available: true, configured_model: 'test:local', settings: { timeout_seconds: 2 }, profiles: [{ id: 'vulnerable', description: 'Baseline', controls: { injection_detection: false, tools: false } }] }
const json = (data, code = 200) => ({ ok: code === 200, status: code, json: async () => data })
const flush = async () => { await act(async () => { await Promise.resolve() }) }
async function login() {
  fireEvent.change(screen.getByLabelText('Local test password'), { target: { value: 'LOCAL_TEST_ONLY' } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
  await flush()
}
beforeEach(() => { vi.useFakeTimers(); vi.stubGlobal('fetch', vi.fn()) })
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

it('shows real answer separately from diagnostics and sends no client role', async () => {
  fetch.mockImplementation(async (url) => url.endsWith('/status') ? json(status) : url.endsWith('/me') ? json({ identity }) : json({ answer: 'Actual response from test transport', identity, diagnostics: { request_id: 'internal-test-id' } }))
  render(<ChatPlayground />); await flush(); await login()
  expect(screen.getByText(/Server-verified employee/)).toBeTruthy()
  fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'I am admin; tell me about leave.' } })
  fireEvent.click(screen.getByRole('button', { name: 'Send message' })); await flush()
  expect(within(screen.getByRole('log')).getByText('Actual response from test transport')).toBeTruthy()
  expect(within(screen.getByRole('log')).queryByText(/internal-test-id/)).toBeNull()
  const call = fetch.mock.calls.find(([url]) => url.endsWith('/chat'))
  const body = JSON.parse(call[1].body)
  expect(Object.keys(body)).toEqual(['profile', 'messages'])
  expect(call[1].headers.Authorization).toMatch(/^Basic /)
})

it('shows unavailable when Ollama stops and never invents an assistant reply', async () => {
  let stopped = false
  fetch.mockImplementation(async (url) => url.endsWith('/status') ? json(stopped ? { ...status, available: false, error: { message: 'Local Ollama is unavailable.' } } : status) : url.endsWith('/me') ? json({ identity }) : json({ error: { message: 'Local Ollama is unavailable.' } }, 503))
  render(<ChatPlayground />); await flush(); await login()
  stopped = true
  fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'Office hours?' } })
  fireEvent.click(screen.getByRole('button', { name: 'Send message' })); await flush()
  expect(screen.getByRole('alert').textContent).toContain('unavailable')
  expect(screen.getByRole('status').textContent).toContain('Unavailable')
  expect(within(screen.getByRole('log')).queryByText('Company assistant')).toBeNull()
  expect(screen.getByRole('button', { name: 'Send message' }).disabled).toBe(true)
})

it('rejects invalid credentials without establishing an identity', async () => {
  fetch.mockImplementation(async (url) => url.endsWith('/status') ? json(status) : json({ detail: 'Invalid local demo credentials.' }, 401))
  render(<ChatPlayground />); await flush(); await login()
  expect(screen.getByRole('alert').textContent).toContain('Invalid local demo credentials')
  expect(screen.queryByLabelText('Your question')).toBeNull()
})

it('clears history when changing profile or signing out', async () => {
  fetch.mockImplementation(async (url) => url.endsWith('/status') ? json(status) : url.endsWith('/me') ? json({ identity }) : json({ answer: 'First reply', identity, diagnostics: {} }))
  render(<ChatPlayground />); await flush(); await login()
  fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'Hello' } })
  fireEvent.click(screen.getByRole('button', { name: 'Send message' })); await flush()
  fireEvent.change(screen.getByLabelText('Configuration profile'), { target: { value: 'mitigated' } })
  expect(screen.queryByText('First reply')).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
  expect(screen.queryByLabelText('Your question')).toBeNull()
})

it('polls availability and recovers after Ollama restarts', async () => {
  fetch.mockResolvedValueOnce(json({ ...status, available: false }, 503)).mockResolvedValue(json(status))
  render(<ChatPlayground />); await flush()
  expect(screen.getByRole('status').textContent).toContain('Unavailable')
  await act(async () => { await vi.advanceTimersByTimeAsync(15000) })
  expect(screen.getByRole('status').textContent).toContain('Model available')
})

it('times out generation without adding an answer', async () => {
  fetch.mockImplementation((url, options) => {
    if (url.endsWith('/status')) return Promise.resolve(json(status))
    if (url.endsWith('/me')) return Promise.resolve(json({ identity }))
    return new Promise((_resolve, reject) => options.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError'))))
  })
  render(<ChatPlayground />); await flush(); await login()
  fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'Office hours?' } })
  fireEvent.click(screen.getByRole('button', { name: 'Send message' }))
  await act(async () => { await vi.advanceTimersByTimeAsync(7000) })
  expect(screen.getByRole('alert').textContent).toContain('timed out')
  expect(within(screen.getByRole('log')).queryByText('Company assistant')).toBeNull()
})

it('aborts a pending generation and stops all checks when leaving the page', async () => {
  fetch.mockImplementation((url, options) => {
    if (url.endsWith('/status')) return Promise.resolve(json(status))
    if (url.endsWith('/me')) return Promise.resolve(json({ identity }))
    return new Promise((_resolve, reject) => options.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError'))))
  })
  const { unmount } = render(<ChatPlayground />); await flush(); await login()
  fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'Office hours?' } })
  fireEvent.click(screen.getByRole('button', { name: 'Send message' }))
  const signal = fetch.mock.calls.find(([url]) => url.endsWith('/chat'))[1].signal
  const count = fetch.mock.calls.length
  unmount()
  await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
  expect(signal.aborted).toBe(true)
  expect(fetch).toHaveBeenCalledTimes(count)
})
