import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, within } from '@testing-library/react'
import { TargetIssues } from './TargetIssues.jsx'
import { jsonResponse, mockApi } from './test-utils.js'

const TARGET_ID = '66666666-6666-4666-8666-666666666666'
const SCAN_1 = '11111111-1111-4111-8111-111111111111'
const SCAN_2 = '22222222-2222-4222-8222-222222222222'
const URL = `GET /api/targets/${TARGET_ID}/issues`

function issue(id, extra = {}) {
  return {
    id: String(id),
    template_id: 'prometheus-metrics',
    matcher_name: '',
    matched_at: 'http://lab.reconops.test/metrics',
    name: 'Prometheus Metrics - Detect',
    severity: 'medium',
    status: 'open',
    first_seen_scan_id: SCAN_1,
    first_seen_at: '2026-12-18T21:30:13.000Z',
    last_seen_scan_id: SCAN_2,
    last_seen_at: '2026-12-28T10:23:38.000Z',
    fixed_at: null,
    ...extra,
  }
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('TargetIssues', () => {
  it('lists issues in the API order with status, severity, and first/last seen links', async () => {
    mockApi({
      [URL]: () =>
        jsonResponse(200, [
          issue(1),
          issue(2, { severity: 'info', name: 'Info thing', matcher_name: 'nginx' }),
          issue(3, { status: 'fixed', fixed_at: '2026-12-20T00:00:00.000Z', name: 'Gone now', severity: 'high' }),
        ]),
    })

    render(<TargetIssues targetId={TARGET_ID} />)

    const rows = await screen.findAllByTestId('issue')
    expect(rows.map((r) => within(r).getByTestId('issue-status').textContent)).toEqual(['Open', 'Open', 'Fixed'])
    expect(screen.getByTestId('issue-counts')).toHaveTextContent('(2 open, 1 fixed)')
    expect(within(rows[0]).getByText('Medium')).toBeInTheDocument()
    expect(within(rows[1]).getByText('prometheus-metrics · nginx')).toBeInTheDocument()
    expect(rows[2]).toHaveClass('row--fixed')

    const [first, last] = within(rows[0]).getAllByRole('link').filter((a) => a.getAttribute('href').startsWith('/scans/'))
    expect(first).toHaveAttribute('href', `/scans/${SCAN_1}`)
    expect(last).toHaveAttribute('href', `/scans/${SCAN_2}`)
  })

  it('shows Nuclei text as plain text and only links http(s) places', async () => {
    const evil = '<img src=x onerror="window.__pwned=1">'
    mockApi({
      [URL]: () =>
        jsonResponse(200, [
          issue(1, { name: evil, template_id: evil, matched_at: 'javascript:alert(1)' }),
          issue(2, { matched_at: 'https://lab.reconops.test/x' }),
        ]),
    })

    const { container } = render(<TargetIssues targetId={TARGET_ID} />)
    await screen.findAllByTestId('issue')

    expect(screen.getAllByText(evil).length).toBeGreaterThan(0)
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('javascript:alert(1)').tagName).toBe('SPAN')
    const external = screen.getByRole('link', { name: 'https://lab.reconops.test/x' })
    expect(external).toHaveAttribute('rel', 'noopener noreferrer')
    expect(external).toHaveAttribute('target', '_blank')
  })

  it('has an empty state', async () => {
    mockApi({ [URL]: () => jsonResponse(200, []) })

    render(<TargetIssues targetId={TARGET_ID} />)

    expect(await screen.findByText(/No issues yet/)).toBeInTheDocument()
    expect(screen.getByTestId('issue-counts')).toHaveTextContent('(0 open, 0 fixed)')
  })

  it('shows an error when the issues cannot be loaded', async () => {
    mockApi({ [URL]: () => jsonResponse(500, { error: 'internal error' }) })

    render(<TargetIssues targetId={TARGET_ID} />)

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load issues: internal error')
  })
})
