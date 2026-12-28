import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, within } from '@testing-library/react'
import { ScanPage } from './ScanPage.jsx'
import { safeHttpUrl, sortFindings } from './scan-format.js'
import { countCalls, jsonResponse, mockApi } from './test-utils.js'

const SCAN_ID = '88888888-8888-4888-8888-888888888888'
const TARGET_ID = '99999999-9999-4999-8999-999999999999'
const SCAN_URL = `GET /api/scans/${SCAN_ID}`
const TARGET_URL = `GET /api/targets/${TARGET_ID}`
const FAST = 20 // ms between polls in tests

function scan(status, extra = {}) {
  const finished = ['done', 'partial', 'failed'].includes(status)
  return {
    id: SCAN_ID,
    target_id: TARGET_ID,
    status,
    failure_reason: null,
    created_at: '2026-12-20T09:00:00.000Z',
    started_at: status === 'queued' ? null : '2026-12-20T09:00:01.000Z',
    finished_at: finished ? '2026-12-20T09:04:43.000Z' : null,
    ports: [],
    findings: [],
    ...extra,
  }
}

const target = () => jsonResponse(200, { id: TARGET_ID, value: 'lab.reconops.test' })

// Answers each poll with the next response in `sequence`, then keeps repeating the last.
function sequence(...responses) {
  let i = 0
  return () => {
    const r = responses[Math.min(i, responses.length - 1)]
    i += 1
    return typeof r === 'function' ? r() : jsonResponse(200, r)
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('ScanPage polling', () => {
  for (const finalStatus of ['done', 'partial', 'failed']) {
    it(`polls until the scan is ${finalStatus}, then stops`, async () => {
      const fetch = mockApi({
        [TARGET_URL]: target,
        [SCAN_URL]: sequence(scan('queued'), scan('running'), scan(finalStatus)),
      })

      render(<ScanPage id={SCAN_ID} intervalMs={FAST} />)

      // Three requests: queued, running, then the final status.
      await vi.waitFor(() =>
        expect(screen.getByTestId('poll-state')).toHaveTextContent('Scan finished. No longer updating.'),
      )
      expect(countCalls(fetch, SCAN_URL)).toBe(3)
      expect(screen.getByTestId('scan-status')).toHaveTextContent(new RegExp(finalStatus, 'i'))

      await sleep(FAST * 8) // many intervals later, still no new request
      expect(countCalls(fetch, SCAN_URL)).toBe(3)
    })
  }

  it('does not poll at all when the scan is already finished', async () => {
    const fetch = mockApi({ [TARGET_URL]: target, [SCAN_URL]: sequence(scan('done')) })

    render(<ScanPage id={SCAN_ID} intervalMs={FAST} />)

    expect(await screen.findByTestId('scan-status')).toHaveTextContent('Done')
    await sleep(FAST * 6)
    expect(countCalls(fetch, SCAN_URL)).toBe(1)
  })

  it('keeps polling through a failed refresh and keeps the last data', async () => {
    const fetch = mockApi({
      [TARGET_URL]: target,
      [SCAN_URL]: sequence(
        scan('running'),
        () => new Response('<html>502</html>', { status: 502 }),
        scan('done'),
      ),
    })

    render(<ScanPage id={SCAN_ID} intervalMs={FAST} />)

    await vi.waitFor(() => expect(screen.getByTestId('scan-status')).toHaveTextContent('Done'))
    expect(countCalls(fetch, SCAN_URL)).toBe(3)
  })

  it('stops polling and says so when the scan does not exist', async () => {
    const fetch = mockApi({ [SCAN_URL]: () => jsonResponse(404, { error: 'scan not found' }) })

    render(<ScanPage id={SCAN_ID} intervalMs={FAST} />)

    expect(await screen.findByRole('alert')).toHaveTextContent('This scan does not exist')
    await sleep(FAST * 6)
    expect(countCalls(fetch, SCAN_URL)).toBe(1)
  })

  it('stops polling when the page is left', async () => {
    const fetch = mockApi({ [TARGET_URL]: target, [SCAN_URL]: sequence(scan('running')) })

    const { unmount } = render(<ScanPage id={SCAN_ID} intervalMs={FAST} />)
    await screen.findByTestId('scan-status')
    unmount()
    const calls = countCalls(fetch, SCAN_URL)

    await sleep(FAST * 6)
    expect(countCalls(fetch, SCAN_URL)).toBe(calls)
  })
})

describe('ScanPage results', () => {
  it('shows status, timings, failure reason, open ports and findings', async () => {
    const result = scan('partial', {
      failure_reason: 'nuclei: timed out after 15 minutes',
      ports: [
        { port: 80, protocol: 'tcp', state: 'open', service: 'http', product: 'nginx', version: null },
        { port: 22, protocol: 'tcp', state: 'closed', service: 'ssh', product: null, version: null },
      ],
      findings: [
        { template_id: 'tech-detect', name: 'Wappalyzer', severity: 'info', matched_at: 'http://lab.reconops.test', matcher_name: 'nginx', description: null },
        { template_id: 'cve-x', name: 'Bad thing', severity: 'high', matched_at: 'http://lab.reconops.test/x', matcher_name: '', description: 'Line one.\nLine two.' },
      ],
    })
    mockApi({ [TARGET_URL]: target, [SCAN_URL]: sequence(result) })

    render(<ScanPage id={SCAN_ID} intervalMs={FAST} />)

    expect(await screen.findByRole('heading', { name: 'Scan of lab.reconops.test' })).toBeInTheDocument()
    expect(screen.getByTestId('scan-status')).toHaveTextContent('Partial')
    expect(screen.getByText('4 min 42 s')).toBeInTheDocument()
    expect(screen.getByTestId('failure-reason')).toHaveTextContent('nuclei: timed out after 15 minutes')

    const ports = within(screen.getByRole('table', { name: 'Open ports' }))
    expect(ports.getAllByRole('row')).toHaveLength(2) // header + port 80; the closed port is left out
    expect(ports.getByText('nginx')).toBeInTheDocument()

    const rows = screen.getAllByTestId('finding')
    expect(rows.map((r) => within(r).getByText(/^(High|Info)$/).textContent)).toEqual(['High', 'Info'])
    const details = within(rows[0]).getByText('Description').closest('details')
    expect(details).not.toHaveAttribute('open') // collapsed until clicked
    expect(within(details).getByText(/Line one\./)).toBeInTheDocument()
  })

  it('renders a malicious finding as plain text, never as HTML', async () => {
    const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>'
    const result = scan('done', {
      ports: [{ port: 80, protocol: 'tcp', state: 'open', service: evil, product: evil, version: evil }],
      findings: [
        { template_id: evil, name: evil, severity: '"><b>x</b>', matched_at: 'javascript:alert(document.cookie)', matcher_name: evil, description: evil },
        { template_id: 't2', name: 'ok', severity: 'low', matched_at: 'data:text/html,<script>alert(1)</script>', matcher_name: '', description: null },
        { template_id: 't3', name: 'ok', severity: 'low', matched_at: 'lab.reconops.test:443', matcher_name: '', description: null },
        { template_id: 't4', name: 'ok', severity: 'low', matched_at: 'https://lab.reconops.test/a?b=<c>', matcher_name: '', description: null },
      ],
    })
    mockApi({ [TARGET_URL]: target, [SCAN_URL]: sequence(result) })

    const { container } = render(<ScanPage id={SCAN_ID} intervalMs={FAST} />)
    await screen.findAllByTestId('finding')

    // The strings show up as text...
    expect(screen.getAllByText(evil).length).toBeGreaterThan(0)
    // ...and nothing was turned into elements or run.
    expect(container.querySelector('img, script, b')).toBeNull()
    expect(window.__pwned).toBeUndefined()

    // An unknown severity gets the neutral badge, not a class built from its text.
    const first = screen.getAllByTestId('finding').find((r) => r.textContent.includes('javascript:'))
    expect(within(first).getByText('Unknown')).toHaveClass('badge badge--unknown')

    // Only the http(s) URL is a link; javascript:, data: and host:port stay text.
    const links = container.querySelectorAll('table.findings a')
    expect(links).toHaveLength(1)
    expect(links[0]).toHaveAttribute('href', 'https://lab.reconops.test/a?b=%3Cc%3E')
    expect(links[0]).toHaveAttribute('rel', 'noopener noreferrer')
    expect(links[0]).toHaveAttribute('target', '_blank')
    expect(screen.getByText('javascript:alert(document.cookie)').tagName).toBe('SPAN')
  })
})

describe('scan helpers', () => {
  it('safeHttpUrl only accepts absolute http(s) URLs', () => {
    expect(safeHttpUrl('http://a.test/x')).toBe('http://a.test/x')
    expect(safeHttpUrl('HTTPS://a.test')).toBe('https://a.test/')
    for (const bad of ['javascript:alert(1)', ' javascript:alert(1)', 'JaVaScRiPt:x', 'data:text/html,x', 'vbscript:x', '//a.test', '/x', 'a.test:443', '', null, 42]) {
      expect(safeHttpUrl(bad)).toBeNull()
    }
  })

  it('sortFindings puts the most severe first and unknown values last', () => {
    const f = (severity, name) => ({ severity, name })
    const sorted = sortFindings([f('info', 'a'), f('weird', 'b'), f('critical', 'c'), f('low', 'd'), f('info', 'e'), f('medium', 'f')])
    expect(sorted.map((x) => x.name)).toEqual(['c', 'f', 'd', 'a', 'e', 'b'])
  })
})
