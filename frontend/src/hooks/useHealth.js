import { useCallback, useEffect, useRef, useState } from 'react'

export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000').replace(/\/+$/, '')
export const HEALTH_URL = `${API_BASE_URL}/api/health`
export const POLL_INTERVAL = 15_000
export const REQUEST_TIMEOUT = 5_000

export function useHealth() {
  const [health, setHealth] = useState({ status: 'loading', data: null, checkedAt: null, message: '' })
  const activeRequest = useRef(null)

  const refresh = useCallback(async () => {
    activeRequest.current?.abort()
    const controller = new AbortController()
    activeRequest.current = controller
    let timedOut = false
    const timeout = setTimeout(() => {
      timedOut = true
      controller.abort()
    }, REQUEST_TIMEOUT)
    setHealth((current) => ({ ...current, status: 'loading', data: null, message: '' }))

    try {
      const response = await fetch(HEALTH_URL, {
        signal: controller.signal,
        cache: 'no-store',
        headers: { Accept: 'application/json' },
      })
      if (!response.ok) throw new Error(`The health service returned HTTP ${response.status}.`)
      const data = await response.json()
      if (data?.status !== 'ok' || data?.database !== 'connected' || data?.service !== 'PromptShield AI') {
        throw new Error('The backend did not return a healthy PromptShield response.')
      }
      if (activeRequest.current !== controller) return
      setHealth({ status: 'connected', data, checkedAt: new Date(), message: 'Backend and SQLite are responding.' })
    } catch (error) {
      if (activeRequest.current !== controller || (controller.signal.aborted && !timedOut)) return
      setHealth({
        status: 'offline', data: null, checkedAt: new Date(),
        message: timedOut ? 'The backend did not respond within 5 seconds.'
          : error instanceof TypeError ? 'The backend could not be reached. Check that the local API is running.'
          : error instanceof SyntaxError ? 'The backend returned an unreadable health response.'
          : error.message,
      })
    } finally {
      clearTimeout(timeout)
    }
  }, [])

  useEffect(() => {
    refresh()
    const interval = setInterval(refresh, POLL_INTERVAL)
    const onVisible = () => { if (document.visibilityState === 'visible') refresh() }
    window.addEventListener('online', refresh)
    window.addEventListener('offline', refresh)
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      activeRequest.current?.abort()
      activeRequest.current = null
      clearInterval(interval)
      window.removeEventListener('online', refresh)
      window.removeEventListener('offline', refresh)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [refresh])

  return { ...health, refresh }
}
