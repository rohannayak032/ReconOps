import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import App from './App.jsx'
import { jsonResponse, mockApi } from './test-utils.js'

const ID = '55555555-5555-4555-8555-555555555555'

const target = {
  id: ID,
  value: 'lab.reconops.test',
  type: 'domain',
  verification_method: null,
  verified_at: null,
  created_at: '2026-12-20T09:00:00.000Z',
  verified: false,
  verification: {
    token: 'c'.repeat(32),
    http: { url: 'http://lab.reconops.test/.well-known/reconops-verify.txt', body: 'c'.repeat(32) },
  },
}

const routes = {
  'GET /api/targets': () => jsonResponse(200, [target]),
  [`GET /api/targets/${ID}`]: () => jsonResponse(200, target),
  [`GET /api/targets/${ID}/scans`]: () => jsonResponse(200, []),
  [`GET /api/targets/${ID}/issues`]: () => jsonResponse(200, []),
  'GET /api/dashboard': () =>
    jsonResponse(200, {
      targets: { total: 1, verified: 0 },
      scans: { total: 0, by_status: { queued: 0, running: 0, done: 0, partial: 0, failed: 0 } },
      issues: { open: 0, fixed: 0, by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 } },
      recent_scans: [],
    }),
  'GET /api/health': () => jsonResponse(200, { status: 'ok', checks: { postgres: 'ok', redis: 'ok' } }),
}

function openAt(path) {
  window.history.replaceState(null, '', path)
  mockApi(routes)
  render(<App />)
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

describe('App routing', () => {
  it('shows the Dashboard at /, with Targets still in the nav', async () => {
    openAt('/')

    expect(screen.getByRole('heading', { name: 'Dashboard' })).toBeInTheDocument()
    expect(await screen.findByTestId('stat-targets')).toHaveTextContent('1')
    expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
    expect(screen.getByRole('link', { name: 'Targets' })).toHaveAttribute('href', '/targets')
  })

  it('goes from the Dashboard to Targets through the nav', async () => {
    openAt('/')

    fireEvent.click(screen.getByRole('link', { name: 'Targets' }))

    expect(window.location.pathname).toBe('/targets')
    expect(screen.getByRole('heading', { name: 'Targets' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Targets' })).toHaveAttribute('aria-current', 'page')
  })

  it('shows the Targets page at /targets', async () => {
    openAt('/targets')

    expect(screen.getByRole('heading', { name: 'Targets' })).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: 'lab.reconops.test' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Targets' })).toHaveAttribute('aria-current', 'page')
  })

  it('keeps the status page reachable at /status', async () => {
    openAt('/status')

    expect(screen.getByRole('heading', { name: 'System status' })).toBeInTheDocument()
    await vi.waitFor(() => expect(screen.getByTestId('overall')).toHaveTextContent('OK'))
  })

  it('opens a target from the list without a page reload, and back works', async () => {
    openAt('/targets')

    fireEvent.click(await screen.findByRole('link', { name: 'lab.reconops.test' }))

    expect(window.location.pathname).toBe(`/targets/${ID}`)
    expect(await screen.findByRole('heading', { name: 'lab.reconops.test' })).toBeInTheDocument()

    // The back button: the browser changes the URL and fires popstate.
    act(() => {
      window.history.replaceState(null, '', '/status')
      window.dispatchEvent(new PopStateEvent('popstate'))
    })
    expect(screen.getByRole('heading', { name: 'System status' })).toBeInTheDocument()
  })

  it('opens a target page directly from its URL', async () => {
    openAt(`/targets/${ID}`)

    expect(await screen.findByTestId('http-url')).toBeInTheDocument()
  })

  it('shows "not found" for unknown paths and non-UUID target ids', () => {
    const fetch = mockApi(routes)
    window.history.replaceState(null, '', '/targets/not-a-uuid')
    render(<App />)

    expect(screen.getByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
    expect(fetch).not.toHaveBeenCalled()
  })
})
