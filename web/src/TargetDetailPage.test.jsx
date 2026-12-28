import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { TargetDetailPage } from './TargetDetailPage.jsx'
import { bodySentTo, jsonResponse, mockApi } from './test-utils.js'

const ID = '44444444-4444-4444-8444-444444444444'
const TOKEN = 'ab'.repeat(16)

const domainTarget = {
  id: ID,
  value: 'lab.reconops.test',
  type: 'domain',
  verification_token: TOKEN,
  verification_method: null,
  verified_at: null,
  created_at: '2026-12-20T09:00:00.000Z',
  verified: false,
  verification: {
    token: TOKEN,
    http: { url: 'http://lab.reconops.test/.well-known/reconops-verify.txt', body: TOKEN },
    dns: { type: 'TXT', name: 'lab.reconops.test', value: `reconops-verify=${TOKEN}` },
  },
}

const ipTarget = {
  ...domainTarget,
  value: '203.0.113.10',
  type: 'ip',
  verification: {
    token: TOKEN,
    http: { url: 'http://203.0.113.10/.well-known/reconops-verify.txt', body: TOKEN },
  },
}

const verifiedTarget = {
  ...domainTarget,
  verified: true,
  verification_method: 'http',
  verified_at: '2026-12-20T10:00:00.000Z',
}

let writeText
beforeEach(() => {
  writeText = vi.fn(async () => {})
  Object.defineProperty(window.navigator, 'clipboard', { value: { writeText }, configurable: true })
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  delete window.navigator.clipboard
})

const noScans = {
  [`GET /api/targets/${ID}/scans`]: () => jsonResponse(200, []),
  [`GET /api/targets/${ID}/issues`]: () => jsonResponse(200, []),
}

const verifyResult = () => screen.findByTestId('verify-result')

describe('TargetDetailPage', () => {
  it('shows the DNS and HTTP verification instructions for a domain', async () => {
    mockApi({ ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, domainTarget) })

    render(<TargetDetailPage id={ID} />)

    expect(await screen.findByRole('heading', { name: 'lab.reconops.test' })).toBeInTheDocument()
    expect(screen.getByText('Unverified')).toBeInTheDocument()
    expect(screen.getByTestId('dns-value')).toHaveTextContent(`reconops-verify=${TOKEN}`)
    expect(screen.getByTestId('http-url')).toHaveTextContent(
      'http://lab.reconops.test/.well-known/reconops-verify.txt',
    )
    expect(screen.getByTestId('http-body')).toHaveTextContent(TOKEN)
    expect(screen.getByLabelText('DNS')).toBeInTheDocument()
    expect(screen.getByLabelText('HTTP')).toBeChecked()
  })

  it('offers only HTTP for an IP target', async () => {
    mockApi({ ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, ipTarget) })

    render(<TargetDetailPage id={ID} />)

    await screen.findByRole('heading', { name: '203.0.113.10' })
    expect(screen.queryByTestId('dns-value')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('DNS')).not.toBeInTheDocument()
    expect(screen.getByLabelText('HTTP')).toBeChecked()
  })

  it('copies the HTTP file URL and the DNS value to the clipboard', async () => {
    mockApi({ ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, domainTarget) })
    render(<TargetDetailPage id={ID} />)

    const copyUrl = await screen.findByRole('button', { name: 'Copy HTTP file URL' })
    fireEvent.click(copyUrl)
    await vi.waitFor(() => expect(copyUrl).toHaveTextContent('Copied!'))
    expect(writeText).toHaveBeenCalledWith(domainTarget.verification.http.url)

    fireEvent.click(screen.getByRole('button', { name: 'Copy DNS TXT value' }))
    await vi.waitFor(() => expect(writeText).toHaveBeenCalledWith(`reconops-verify=${TOKEN}`))
  })

  it('says when copying fails', async () => {
    writeText.mockRejectedValue(new Error('denied'))
    mockApi({ ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, domainTarget) })
    render(<TargetDetailPage id={ID} />)

    const copy = await screen.findByRole('button', { name: 'Copy file contents' })
    fireEvent.click(copy)

    await vi.waitFor(() => expect(copy).toHaveTextContent('Copy failed'))
  })

  it('verifies with the chosen method and shows success', async () => {
    const fetch = mockApi({
      ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, domainTarget),
      [`POST /api/targets/${ID}/verify`]: () =>
        jsonResponse(200, { ...verifiedTarget, verification_method: 'dns' }),
    })
    render(<TargetDetailPage id={ID} />)
    fireEvent.click(await screen.findByLabelText('DNS'))

    fireEvent.click(screen.getByRole('button', { name: 'Verify' }))

    expect(await verifyResult()).toHaveTextContent('Verified via DNS')
    expect(bodySentTo(fetch, `POST /api/targets/${ID}/verify`)).toEqual({ method: 'dns' })
    expect(screen.getByText('Verified')).toBeInTheDocument() // badge updated
  })

  it('shows "not found yet" when the check fails (422)', async () => {
    const fetch = mockApi({
      ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, domainTarget),
      [`POST /api/targets/${ID}/verify`]: () => jsonResponse(422, { verified: false }),
    })
    render(<TargetDetailPage id={ID} />)

    fireEvent.click(await screen.findByRole('button', { name: 'Verify' }))

    const result = await verifyResult()
    expect(result).toHaveTextContent('Not found yet. The file')
    expect(bodySentTo(fetch, `POST /api/targets/${ID}/verify`)).toEqual({ method: 'http' })
    expect(screen.getByText('Unverified')).toBeInTheDocument()
  })

  it("shows the API's message for other verify errors", async () => {
    mockApi({
      ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, domainTarget),
      [`POST /api/targets/${ID}/verify`]: () => jsonResponse(500, { error: 'internal error' }),
    })
    render(<TargetDetailPage id={ID} />)

    fireEvent.click(await screen.findByRole('button', { name: 'Verify' }))

    expect(await verifyResult()).toHaveTextContent('Could not check: internal error')
  })

  it('says when the target does not exist', async () => {
    mockApi({ [`GET /api/targets/${ID}`]: () => jsonResponse(404, { error: 'target not found' }) })

    render(<TargetDetailPage id={ID} />)

    expect(await screen.findByRole('alert')).toHaveTextContent('This target does not exist')
  })

  it('treats target text as text, not HTML', async () => {
    const sneaky = { ...domainTarget, value: '<img src=x onerror=alert(1)>' }
    mockApi({ ...noScans,
      [`GET /api/targets/${ID}`]: () => jsonResponse(200, sneaky) })

    const { container } = render(<TargetDetailPage id={ID} />)

    expect(await screen.findByRole('heading', { name: sneaky.value })).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
  })
})
