import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, within } from '@testing-library/react'
import { DashboardPage } from './DashboardPage.jsx'
import { jsonResponse, mockApi } from './test-utils.js'

const zeroStatus = { queued: 0, running: 0, done: 0, partial: 0, failed: 0 }
const zeroSeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 }

const SCAN_ID = '11111111-1111-4111-8111-111111111111'
const TARGET_ID = '22222222-2222-4222-8222-222222222222'

const full = {
  targets: { total: 4, verified: 1 },
  scans: { total: 10, by_status: { ...zeroStatus, running: 1, done: 8, failed: 1 } },
  issues: { open: 20, fixed: 3, by_severity: { ...zeroSeverity, high: 1, medium: 1, info: 18 } },
  recent_scans: [
    {
      id: SCAN_ID,
      target_id: TARGET_ID,
      target_value: 'lab.reconops.test',
      status: 'running',
      failure_reason: null,
      started_at: '2026-12-28T10:12:35.000Z',
      finished_at: null,
      created_at: '2026-12-28T10:12:35.000Z',
    },
  ],
}

const empty = {
  targets: { total: 0, verified: 0 },
  scans: { total: 0, by_status: zeroStatus },
  issues: { open: 0, fixed: 0, by_severity: zeroSeverity },
  recent_scans: [],
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('DashboardPage', () => {
  it('shows the stat cards', async () => {
    mockApi({ 'GET /api/dashboard': () => jsonResponse(200, full) })

    render(<DashboardPage />)

    const targets = await screen.findByTestId('stat-targets')
    expect(targets).toHaveTextContent('4')
    expect(targets).toHaveTextContent('1 verified')
    const scans = screen.getByTestId('stat-scans')
    expect(scans).toHaveTextContent('10')
    // Only statuses that have scans are listed.
    expect(within(scans).getAllByTestId('scan-status').map((b) => b.textContent)).toEqual(['Running', 'Done', 'Failed'])
    const issues = screen.getByTestId('stat-issues')
    expect(issues).toHaveTextContent('Open issues')
    expect(issues).toHaveTextContent('20')
    expect(issues).toHaveTextContent('3 fixed')
  })

  it('draws the severity bar in proportion, with a count for every severity', async () => {
    mockApi({ 'GET /api/dashboard': () => jsonResponse(200, full) })

    const { container } = render(<DashboardPage />)

    const bar = await screen.findByRole('img', { name: 'Open issues: 1 high, 1 medium, 18 info' })
    const rects = [...bar.querySelectorAll('rect')]
    expect(rects.map((r) => r.getAttribute('class'))).toEqual(['sev-fill--high', 'sev-fill--medium', 'sev-fill--info'])
    expect(rects.map((r) => Number(r.getAttribute('width')))).toEqual([5, 5, 90])
    expect(rects.map((r) => Number(r.getAttribute('x')))).toEqual([0, 5, 10])
    expect(screen.getByTestId('severity-info')).toHaveTextContent('18')
    expect(screen.getByTestId('severity-critical')).toHaveTextContent('0')
    // No inline styles anywhere: the CSP (default-src 'self') would block them.
    expect(container.querySelector('[style]')).toBeNull()
  })

  it('lists the recent scans with links to the target and the scan', async () => {
    mockApi({ 'GET /api/dashboard': () => jsonResponse(200, full) })

    render(<DashboardPage />)

    const [row] = await screen.findAllByTestId('recent-scan')
    expect(within(row).getByRole('link', { name: 'lab.reconops.test' })).toHaveAttribute('href', `/targets/${TARGET_ID}`)
    expect(within(row).getByRole('link', { name: 'View' })).toHaveAttribute('href', `/scans/${SCAN_ID}`)
    expect(within(row).getByTestId('scan-status')).toHaveTextContent('Running')
  })

  it('has friendly empty states', async () => {
    mockApi({ 'GET /api/dashboard': () => jsonResponse(200, empty) })

    render(<DashboardPage />)

    expect(await screen.findByText('No open issues.')).toBeInTheDocument()
    expect(screen.getByText(/No scans yet\./)).toBeInTheDocument()
    expect(screen.getByTestId('stat-scans')).toHaveTextContent('none yet')
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
  })

  it('shows an error when the API fails', async () => {
    mockApi({ 'GET /api/dashboard': () => jsonResponse(500, { error: 'internal error' }) })

    render(<DashboardPage />)

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load the dashboard: internal error')
  })
})
