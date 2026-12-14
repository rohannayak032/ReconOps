import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { HealthStatus } from './HealthStatus.jsx'

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function mockFetch(impl) {
  const fn = vi.fn(impl)
  vi.stubGlobal('fetch', fn)
  return fn
}

// Wait for the first poll to finish (the overall label leaves "Checking…").
async function overallAfterFirstPoll() {
  const el = screen.getByTestId('overall')
  await vi.waitFor(() => expect(el).not.toHaveTextContent('Checking'))
  return el
}

const service = (key) => screen.getByTestId(`service-${key}`)

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('HealthStatus', () => {
  it('shows "Checking…" before the first response arrives', () => {
    mockFetch(() => new Promise(() => {})) // never settles

    render(<HealthStatus />)

    expect(screen.getByTestId('overall')).toHaveTextContent('Checking…')
    expect(service('postgres')).toHaveAttribute('data-status', 'unknown')
  })

  it('ok: shows OK with postgres and redis green', async () => {
    const fetch = mockFetch(async () =>
      jsonResponse(200, { status: 'ok', checks: { postgres: 'ok', redis: 'ok' } }),
    )

    render(<HealthStatus />)

    expect(await overallAfterFirstPoll()).toHaveTextContent('OK')
    expect(service('postgres')).toHaveAttribute('data-status', 'ok')
    expect(service('postgres')).toHaveTextContent('ok')
    expect(service('redis')).toHaveAttribute('data-status', 'ok')
    expect(screen.getByText(/Last checked/)).toBeInTheDocument()
    expect(fetch).toHaveBeenCalledWith('/api/health', expect.anything())
  })

  it('error (unreachable): network failure shows API unreachable and unknown services', async () => {
    mockFetch(async () => {
      throw new TypeError('Failed to fetch')
    })

    render(<HealthStatus />)

    const overall = await overallAfterFirstPoll()
    expect(overall).toHaveTextContent('API unreachable')
    expect(screen.getByText('(network error)')).toBeInTheDocument()
    expect(service('postgres')).toHaveAttribute('data-status', 'unknown')
    expect(service('redis')).toHaveAttribute('data-status', 'unknown')
  })

  it('error (unreachable): a non-JSON 502 from the proxy counts as unreachable', async () => {
    mockFetch(async () => new Response('<html>502 Bad Gateway</html>', { status: 502 }))

    render(<HealthStatus />)

    expect(await overallAfterFirstPoll()).toHaveTextContent('API unreachable')
    expect(screen.getByText('(HTTP 502)')).toBeInTheDocument()
    expect(service('redis')).toHaveAttribute('data-status', 'unknown')
  })

  it('error (degraded): a 503 body shows which dependency is down', async () => {
    mockFetch(async () =>
      jsonResponse(503, { status: 'error', checks: { postgres: 'ok', redis: 'error' } }),
    )

    render(<HealthStatus />)

    expect(await overallAfterFirstPoll()).toHaveTextContent('Degraded')
    expect(service('postgres')).toHaveAttribute('data-status', 'ok')
    expect(service('redis')).toHaveAttribute('data-status', 'error')
    expect(service('redis')).toHaveTextContent('error')
  })

  it('polls again after the interval and updates the status', async () => {
    // Hold the second request open until the first result has been asserted.
    let failSecondPoll
    const secondPoll = new Promise((_, reject) => {
      failSecondPoll = () => reject(new TypeError('Failed to fetch'))
    })
    const fetch = mockFetch()
      .mockResolvedValueOnce(jsonResponse(200, { status: 'ok', checks: { postgres: 'ok', redis: 'ok' } }))
      .mockReturnValueOnce(secondPoll)

    render(<HealthStatus intervalMs={20} />)

    expect(await overallAfterFirstPoll()).toHaveTextContent('OK')
    await vi.waitFor(() => expect(fetch).toHaveBeenCalledTimes(2))
    failSecondPoll()
    await vi.waitFor(() => expect(screen.getByTestId('overall')).toHaveTextContent('API unreachable'))
    expect(service('postgres')).toHaveAttribute('data-status', 'unknown')
  })
})
