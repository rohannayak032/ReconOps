import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { TargetsPage } from './TargetsPage.jsx'
import { jsonResponse, mockApi, sentBody } from './test-utils.js'

const NEW_ID = '11111111-1111-4111-8111-111111111111'

const TARGETS = [
  {
    id: '22222222-2222-4222-8222-222222222222',
    value: 'lab.reconops.test',
    type: 'domain',
    verification_method: 'http',
    verified_at: '2026-12-20T10:00:00.000Z',
    created_at: '2026-12-20T09:00:00.000Z',
    verified: true,
  },
  {
    id: '33333333-3333-4333-8333-333333333333',
    value: '203.0.113.10',
    type: 'ip',
    verification_method: null,
    verified_at: null,
    created_at: '2026-12-19T09:00:00.000Z',
    verified: false,
  },
]

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

function addTarget(value, type = 'domain') {
  fireEvent.change(screen.getByLabelText('Domain or IP'), { target: { value } })
  fireEvent.change(screen.getByLabelText('Type'), { target: { value: type } })
  fireEvent.click(screen.getByRole('button', { name: 'Add target' }))
}

describe('TargetsPage', () => {
  it('lists targets with a verified badge and links to each one', async () => {
    mockApi({ 'GET /api/targets': () => jsonResponse(200, TARGETS) })

    render(<TargetsPage />)

    const lab = await screen.findByTestId('target-lab.reconops.test')
    expect(within(lab).getByText('Verified')).toBeInTheDocument()
    expect(within(lab).getByRole('link', { name: 'lab.reconops.test' })).toHaveAttribute(
      'href',
      `/targets/${TARGETS[0].id}`,
    )
    const ip = screen.getByTestId('target-203.0.113.10')
    expect(within(ip).getByText('Unverified')).toBeInTheDocument()
    expect(within(ip).getByText('IP')).toBeInTheDocument()
  })

  it('shows an empty state when there are no targets', async () => {
    mockApi({ 'GET /api/targets': () => jsonResponse(200, []) })

    render(<TargetsPage />)

    expect(await screen.findByText(/No targets yet/)).toBeInTheDocument()
  })

  it('shows an error when the list cannot be loaded', async () => {
    mockApi({ 'GET /api/targets': () => new Response('<html>502</html>', { status: 502 }) })

    render(<TargetsPage />)

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load targets: The API answered HTTP 502.')
  })

  it("shows the API's message for a 400", async () => {
    const fetch = mockApi({
      'GET /api/targets': () => jsonResponse(200, []),
      'POST /api/targets': () => jsonResponse(400, { error: 'value is not a valid domain name' }),
    })
    render(<TargetsPage />)
    await screen.findByText(/No targets yet/)

    addTarget('not a domain')

    expect(await screen.findByRole('alert')).toHaveTextContent(
      "Can't add this target: value is not a valid domain name.",
    )
    expect(sentBody(fetch, 1)).toEqual({ value: 'not a domain', type: 'domain' })
    expect(window.location.pathname).toBe('/')
  })

  it('explains a 409 duplicate', async () => {
    mockApi({
      'GET /api/targets': () => jsonResponse(200, TARGETS),
      'POST /api/targets': () => jsonResponse(409, { error: 'target already exists' }),
    })
    render(<TargetsPage />)
    await screen.findByTestId('target-lab.reconops.test')

    addTarget('lab.reconops.test')

    expect(await screen.findByRole('alert')).toHaveTextContent('That target has already been added.')
  })

  it('says so when the API cannot be reached', async () => {
    mockApi({
      'GET /api/targets': () => jsonResponse(200, []),
      'POST /api/targets': () => {
        throw new TypeError('Failed to fetch')
      },
    })
    render(<TargetsPage />)
    await screen.findByText(/No targets yet/)

    addTarget('example.com')

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not reach the API')
  })

  it("goes to the new target's page after adding it", async () => {
    const fetch = mockApi({
      'GET /api/targets': () => jsonResponse(200, []),
      'POST /api/targets': () => jsonResponse(201, { id: NEW_ID, value: '203.0.113.10', type: 'ip' }),
    })
    render(<TargetsPage />)
    await screen.findByText(/No targets yet/)

    addTarget('203.0.113.10', 'ip')

    await vi.waitFor(() => expect(window.location.pathname).toBe(`/targets/${NEW_ID}`))
    expect(sentBody(fetch, 1)).toEqual({ value: '203.0.113.10', type: 'ip' })
  })
})
