// Verifying ownership can take a few seconds (DNS lookup or an HTTP fetch on
// the API side), so this is longer than the health check's timeout.
export const API_TIMEOUT_MS = 15000

/**
 * Call the API through the /api proxy.
 *
 * Never throws for HTTP or network problems: it returns
 *   { ok, status, data, error }
 * where `error` is a short message to show the user. The API's own
 * `{ "error": "..." }` text is used when there is one. Only an abort from the
 * caller's `signal` (the page was left) is thrown, so it can be ignored.
 *
 * @param {string} path  e.g. "/targets"; any user-provided part must already be encoded
 * @param {{ method?: string, body?: unknown, signal?: AbortSignal, timeoutMs?: number }} [options]
 */
export async function apiFetch(path, { method = 'GET', body, signal, timeoutMs = API_TIMEOUT_MS } = {}) {
  const signals = [AbortSignal.timeout(timeoutMs)]
  if (signal) signals.push(signal)

  const headers = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  let res
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.any(signals),
    })
  } catch (err) {
    if (signal?.aborted) throw err
    if (err.name === 'TimeoutError') return failure(0, 'The API took too long to answer. Try again.')
    return failure(0, 'Could not reach the API. Is it running?')
  }

  let data = null
  try {
    data = await res.json()
  } catch {
    if (signal?.aborted) throw signal.reason
    // A non-JSON body, e.g. nginx's HTML 502 page when the api is down.
    return failure(res.status, res.ok ? 'Unexpected response from the API.' : `The API answered HTTP ${res.status}.`)
  }

  if (res.ok) return { ok: true, status: res.status, data, error: null }
  const message = typeof data?.error === 'string' ? data.error : `The API answered HTTP ${res.status}.`
  return { ok: false, status: res.status, data, error: message }
}

function failure(status, error) {
  return { ok: false, status, data: null, error }
}

export function formatDate(iso) {
  return iso ? new Date(iso).toLocaleString() : ''
}
