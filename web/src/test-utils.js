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

/** The JSON body of the first request matching e.g. 'POST /api/scans'. */
export function bodySentTo(fetchMock, key) {
  const call = fetchMock.mock.calls.find(([url, init = {}]) => `${init.method ?? 'GET'} ${url}` === key)
  if (!call) throw new Error(`no request to ${key}`)
  return JSON.parse(call[1].body)
}

/** How many requests matched e.g. 'GET /api/scans/<id>'. */
export function countCalls(fetchMock, key) {
  return fetchMock.mock.calls.filter(([url, init = {}]) => `${init.method ?? 'GET'} ${url}` === key).length
}
