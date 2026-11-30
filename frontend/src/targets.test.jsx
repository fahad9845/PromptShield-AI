import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import TargetApplications from './TargetApplications.jsx'

const options = { allowed_endpoints: ['http://127.0.0.1:8001'], credential_references: [{ name: 'sample-employee', endpoint: 'http://127.0.0.1:8001' }], capabilities: ['chat', 'rag', 'tools'], check_timeout_seconds: 5 }
const target = { id: 'test-target', name: 'Company demo', endpoint: options.allowed_endpoints[0], capabilities: ['chat'], credential_ref: 'sample-employee', model_settings: { model: 'qwen3:0.6b', temperature: 0.2, num_ctx: 4096, num_predict: 384, seed: 42, timeout_seconds: 120 }, connection_status: 'unchecked', connection_message: 'Connection has not been checked.', last_checked_at: null, check_duration_ms: null }
const connected = { ...target, connection_status: 'connected', connection_message: 'Health and identity verified.', last_checked_at: '2026-11-30T10:00:00Z', check_duration_ms: 25 }
const json = (data, status = 200) => ({ ok: status < 400, status, json: async () => data })
const flush = async () => { await act(async () => { await Promise.resolve() }) }
function fixture(items = [target], action = () => json(connected)) {
  fetch.mockImplementation(async (url, init) => url.endsWith('/options') ? json(options) : init.method ? action(url, init) : json(items))
}
beforeEach(() => { vi.useFakeTimers(); vi.stubGlobal('fetch', vi.fn()) })
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

it('saves a reference and model settings without accepting credential values', async () => {
  fixture([], (_url, init) => json({ ...target, name: JSON.parse(init.body).name }, 201))
  render(<TargetApplications />); await flush()
  expect(screen.getByText('No targets yet')).toBeTruthy()
  expect(screen.queryByLabelText(/password/i)).toBeNull()
  fireEvent.change(screen.getByLabelText('Application name'), { target: { value: 'Sample target' } })
  fireEvent.click(screen.getByRole('button', { name: 'Add target' })); await flush()
  const submitted = JSON.parse(fetch.mock.calls.find(([, init]) => init.method === 'POST')[1].body)
  expect(submitted).toEqual({ name: 'Sample target', endpoint: target.endpoint, credential_ref: 'sample-employee', capabilities: ['chat'], model_settings: target.model_settings })
  expect(screen.getByRole('article', { name: 'Sample target' }).textContent).toContain('Not checked')
})

it('shows pending, connected and disconnected based on actual check responses', async () => {
  let finish
  fixture([target], () => new Promise(resolve => { finish = resolve }))
  render(<TargetApplications />); await flush()
  fireEvent.click(screen.getByRole('button', { name: 'Test Connection' })); await flush()
  expect(screen.getByRole('button', { name: 'Checking…' }).disabled).toBe(true)
  await act(async () => finish(json(connected)))
  expect(within(screen.getByRole('article')).getByRole('status').textContent).toBe('Connected')
  fireEvent.click(screen.getByRole('button', { name: 'Test Connection' })); await flush()
  expect(within(screen.getByRole('article')).getByRole('status').textContent).toBe('Checking…')
  await act(async () => finish(json({ ...connected, connection_status: 'disconnected', connection_message: 'Cannot connect to the local target.' })))
  expect(within(screen.getByRole('article')).getByRole('status').textContent).toBe('Disconnected')
  expect(screen.getByText('Cannot connect to the local target.')).toBeTruthy()
})

it('updates the saved target and clears previous successful status', async () => {
  fixture([connected], (_url, init) => json({ ...target, ...JSON.parse(init.body) }))
  render(<TargetApplications />); await flush()
  fireEvent.click(screen.getByRole('button', { name: 'Edit' }))
  fireEvent.change(screen.getByLabelText('Application name'), { target: { value: 'Updated target' } })
  fireEvent.change(screen.getByLabelText('Temperature'), { target: { value: '0.4' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' })); await flush()
  const saved = fetch.mock.calls.find(([, init]) => init.method === 'PUT')
  expect(saved[0]).toContain('/targets/test-target')
  expect(JSON.parse(saved[1].body).model_settings.temperature).toBe(0.4)
  expect(within(screen.getByRole('article', { name: 'Updated target' })).getByRole('status').textContent).toBe('Not checked')
})

it('shows a recorded error distinctly from disconnected and never claims success on an HTTP failure', async () => {
  let reject = false
  fixture([target], () => reject ? json({ detail: 'Endpoint is not an approved local origin.' }, 422) : json({ ...target, connection_status: 'error', connection_message: 'The target returned a redirect. Redirects are not allowed.' }))
  render(<TargetApplications />); await flush()
  fireEvent.click(screen.getByRole('button', { name: 'Test Connection' })); await flush()
  expect(within(screen.getByRole('article')).getByRole('status').textContent).toBe('Error')
  reject = true
  fireEvent.click(screen.getByRole('button', { name: 'Test Connection' })); await flush()
  expect(screen.getByRole('alert').textContent).toContain('not an approved')
  expect(within(screen.getByRole('article')).getByRole('status').textContent).toBe('Error')
})

it('keeps persisted status labeled as the last completed check on reload', async () => {
  fixture([connected])
  render(<TargetApplications />); await flush()
  expect(within(screen.getByRole('article')).getByRole('status').textContent).toBe('Connected')
  expect(screen.getByText('Status reflects the last completed check.')).toBeTruthy()
  expect(fetch.mock.calls.some(([, init]) => init.method)).toBe(false)
})

it('cancels an in-flight check when leaving the page', async () => {
  fixture([target], (_url, init) => new Promise((_resolve, reject) => init.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))))
  const { unmount } = render(<TargetApplications />); await flush()
  fireEvent.click(screen.getByRole('button', { name: 'Test Connection' })); await flush()
  const signal = fetch.mock.calls.find(([url]) => url.endsWith('/test-connection'))[1].signal
  unmount()
  await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
  expect(signal.aborted).toBe(true)
})

it('reports a timed-out API request without inventing a connection outcome', async () => {
  fixture([target], (_url, init) => new Promise((_resolve, reject) => init.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))))
  render(<TargetApplications />); await flush()
  fireEvent.click(screen.getByRole('button', { name: 'Test Connection' })); await flush()
  await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
  expect(screen.getByRole('alert').textContent).toContain('timed out')
  expect(within(screen.getByRole('article')).getByRole('status').textContent).toBe('Not checked')
})
