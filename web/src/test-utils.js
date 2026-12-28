import { vi } from 'vitest'

export function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

/**
 * Stub fetch with a table of routes: { 'GET /api/targets': () => Response, ... }.
 * An unknown route fails the test loudly. Returns the vi.fn so calls can be checked.
 */
export function mockApi(routes) {
  const fn = vi.fn(async (url, init = {}) => {
    const key = `${init.method ?? 'GET'} ${url}`
    const handler = routes[key]
    if (!handler) throw new Error(`unexpected request: ${key}`)
    return handler(init)
  })
  vi.stubGlobal('fetch', fn)
  return fn
}

/** The JSON body sent in the nth call to the fetch mock. */
export function sentBody(fetchMock, n) {
  return JSON.parse(fetchMock.mock.calls[n][1].body)
}
