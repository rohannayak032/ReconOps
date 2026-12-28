import { useEffect, useState } from 'react'
import { apiFetch } from './api.js'

export const SCAN_POLL_MS = 3000
// A scan in one of these states never changes again, so polling stops.
export const FINAL_STATUSES = new Set(['done', 'partial', 'failed'])

/**
 * Load GET /scans/:id, then poll it every `intervalMs` until the scan is
 * finished. The next request is only scheduled after the previous one
 * settles, so a slow API never causes overlapping requests. A failed refresh
 * (network, 5xx) keeps the last data and tries again; a 404 stops.
 *
 * @returns {{ scan: object|null, error: string|null, notFound: boolean, polling: boolean,
 *             checkedAt: number|null }}  checkedAt: when the last answer came (ms)
 */
export function useScan(id, { intervalMs = SCAN_POLL_MS } = {}) {
  const [state, setState] = useState({ scan: null, error: null, notFound: false, polling: true, checkedAt: null })

  useEffect(() => {
    const leave = new AbortController()
    let timer

    async function poll() {
      let res
      try {
        res = await apiFetch(`/scans/${encodeURIComponent(id)}`, { signal: leave.signal })
      } catch {
        return // page left mid-request
      }
      const notFound = res.status === 404 || res.status === 400
      const finished = res.ok && FINAL_STATUSES.has(res.data.status)
      const keepPolling = !finished && !notFound
      setState((prev) => ({
        scan: res.ok ? res.data : prev.scan,
        error: res.ok ? null : res.error,
        notFound,
        polling: keepPolling,
        checkedAt: Date.now(),
      }))
      if (keepPolling && !leave.signal.aborted) timer = setTimeout(poll, intervalMs)
    }

    poll()
    return () => {
      leave.abort()
      clearTimeout(timer)
    }
  }, [id, intervalMs])

  return state
}
