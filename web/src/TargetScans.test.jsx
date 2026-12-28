import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { TargetScans } from './TargetScans.jsx'
import { bodySentTo, jsonResponse, mockApi } from './test-utils.js'

const TARGET_ID = '66666666-6666-4666-8666-666666666666'
const NEW_SCAN = '77777777-7777-4777-8777-777777777777'
const SCANS_URL = `GET /api/targets/${TARGET_ID}/scans`

const verified = { id: TARGET_ID, value: 'lab.reconops.test', verified: true }
const unverified = { ...verified, verified: false }

function scan(n, status) {
  const id = `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
  return {
    id,
    target_id: TARGET_ID,
    status,
    failure_reason: null,
    started_at: '2026-12-20T09:00:00.000Z',
    finished_at: ['done', 'partial', 'failed'].includes(status) ? '2026-12-20T09:05:00.000Z' : null,
    created_at: '2026-12-20T09:00:00.000Z',
  }
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})

const startButton = () => screen.getByRole('button', { name: /Start scan|Starting/ })

describe('TargetScans', () => {
  it('lists recent scans with a badge for each status', async () => {
    const scans = ['queued', 'running', 'done', 'partial', 'failed'].map((s, i) => scan(i + 1, s))
    mockApi({ [SCANS_URL]: () => jsonResponse(200, scans) })

    render(<TargetScans target={verified} />)

    const table = await screen.findByRole('table', { name: 'Recent scans' })
    const badges = within(table).getAllByTestId('scan-status').map((b) => b.textContent)
    expect(badges).toEqual(['Queued', 'Running', 'Done', 'Partial', 'Failed'])
    expect(within(screen.getByTestId(`scan-${scans[2].id}`)).getByRole('link', { name: 'View' })).toHaveAttribute(
      'href',
      `/scans/${scans[2].id}`,
    )
  })

  it('shows at most 10 scans', async () => {
    const scans = Array.from({ length: 12 }, (_, i) => scan(i + 1, 'done'))
    mockApi({ [SCANS_URL]: () => jsonResponse(200, scans) })

    render(<TargetScans target={verified} />)

    expect(await screen.findAllByTestId('scan-status')).toHaveLength(10)
    expect(screen.getByText('Showing the latest 10 of 12 scans.')).toBeInTheDocument()
  })

  it('says when there are no scans yet', async () => {
    mockApi({ [SCANS_URL]: () => jsonResponse(200, []) })

    render(<TargetScans target={verified} />)

    expect(await screen.findByText('No scans yet.')).toBeInTheDocument()
  })

  it('disables Start scan for an unverified target', async () => {
    mockApi({ [SCANS_URL]: () => jsonResponse(200, []) })

    render(<TargetScans target={unverified} />)

    await screen.findByText('No scans yet.')
    expect(startButton()).toBeDisabled()
    expect(screen.getByText(/Verify ownership first/)).toBeInTheDocument()
  })

  it('starts a scan, disables the button while waiting, then opens the scan', async () => {
    let answer
    const fetch = mockApi({
      [SCANS_URL]: () => jsonResponse(200, []),
      'POST /api/scans': () => new Promise((resolve) => { answer = resolve }),
    })
    render(<TargetScans target={verified} />)
    await screen.findByText('No scans yet.')

    fireEvent.click(startButton())

    await vi.waitFor(() => expect(startButton()).toBeDisabled())
    expect(startButton()).toHaveTextContent('Starting…')
    expect(bodySentTo(fetch, 'POST /api/scans')).toEqual({ targetId: TARGET_ID })

    answer(jsonResponse(202, { ...scan(1, 'queued'), id: NEW_SCAN }))
    await vi.waitFor(() => expect(window.location.pathname).toBe(`/scans/${NEW_SCAN}`))
  })

  it('explains a 403 (target not verified)', async () => {
    mockApi({
      [SCANS_URL]: () => jsonResponse(200, []),
      'POST /api/scans': () => jsonResponse(403, { error: 'target is not verified' }),
    })
    // The page thinks it's verified, the API disagrees (e.g. changed in another tab).
    render(<TargetScans target={verified} />)
    await screen.findByText('No scans yet.')

    fireEvent.click(startButton())

    expect(await screen.findByRole('alert')).toHaveTextContent("This target isn't verified yet.")
    expect(startButton()).toBeEnabled()
    expect(window.location.pathname).toBe('/')
  })

  it("shows the API's message for other errors", async () => {
    mockApi({
      [SCANS_URL]: () => jsonResponse(200, []),
      'POST /api/scans': () => jsonResponse(503, { error: 'could not queue scan, try again' }),
    })
    render(<TargetScans target={verified} />)
    await screen.findByText('No scans yet.')

    fireEvent.click(startButton())

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Could not start the scan: could not queue scan, try again',
    )
  })
})
