import { useEffect, useState } from 'react'

export const HEALTH_URL = '/api/health'
export const POLL_INTERVAL_MS = 5000
export const REQUEST_TIMEOUT_MS = 4000

/**
 * Turn one fetch attempt into a status the page can show.
 * The API answers 200 (all ok) or 503 (something down) with a JSON body; both
 * are real answers. Anything else (network error, timeout, a non-JSON page
 * from the proxy) means we can't reach the API.
 */
async function checkHealth(signal) {
  let res
  try {
    res = await fetch(HEALTH_URL, { signal, headers: { Accept: 'application/json' } })
  } catch (err) {
    if (err.name === 'TimeoutError') return unreachable('request timed out')
    if (err.name === 'AbortError') throw err // component unmounted
    return unreachable('network error')
  }

  if (res.status !== 200 && res.status !== 503) {
    return unreachable(`HTTP ${res.status}`)
  }

  let body
  try {
    body = await res.json()
  } catch {
    return unreachable(`HTTP ${res.status}, response was not JSON`)
  }
  if (!body || typeof body.checks !== 'object' || body.checks === null) {
    return unreachable('unexpected response from API')
  }

  return {
    state: body.status === 'ok' && res.status === 200 ? 'ok' : 'degraded',
    checks: {
      postgres: body.checks.postgres === 'ok' ? 'ok' : 'error',
      redis: body.checks.redis === 'ok' ? 'ok' : 'error',
    },
    error: null,
  }
}

function unreachable(reason) {
  return {
    state: 'unreachable',
    checks: { postgres: 'unknown', redis: 'unknown' },
    error: reason,
  }
}

/**
 * Poll the API health endpoint. The next request is scheduled only after the
 * previous one settles, so a slow API never causes overlapping requests.
 *
 * @returns {{ state: 'loading'|'ok'|'degraded'|'unreachable',
 *             checks: { postgres: string, redis: string },
 *             error: string|null, checkedAt: Date|null }}
 */
export function useHealth({ intervalMs = POLL_INTERVAL_MS, timeoutMs = REQUEST_TIMEOUT_MS } = {}) {
  const [health, setHealth] = useState({
    state: 'loading',
    checks: { postgres: 'unknown', redis: 'unknown' },
    error: null,
    checkedAt: null,
  })

  useEffect(() => {
    const unmount = new AbortController()
    let timer

    async function poll() {
      const signal = AbortSignal.any([unmount.signal, AbortSignal.timeout(timeoutMs)])
      try {
        const result = await checkHealth(signal)
        setHealth({ ...result, checkedAt: new Date() })
      } catch {
        return // unmounted mid-request
      }
      if (!unmount.signal.aborted) timer = setTimeout(poll, intervalMs)
    }

    poll()
    return () => {
      unmount.abort()
      clearTimeout(timer)
    }
  }, [intervalMs, timeoutMs])

  return health
}
