import { useEffect, useState } from 'react'
import { apiFetch, formatDate } from './api.js'
import { CopyButton } from './CopyButton.jsx'
import { Link } from './Link.jsx'
import { TargetIssues } from './TargetIssues.jsx'
import { TargetScans } from './TargetScans.jsx'
import { VerifiedBadge } from './VerifiedBadge.jsx'
import './Targets.css'

const METHOD_NAMES = { dns: 'DNS', http: 'HTTP' }

/** @param {{ id: string }} props  a target id (the router only passes UUIDs) */
export function TargetDetailPage({ id }) {
  const [page, setPage] = useState({ loading: true, target: null, error: null })

  useEffect(() => {
    const leave = new AbortController()
    apiFetch(`/targets/${encodeURIComponent(id)}`, { signal: leave.signal })
      .then(({ ok, status, data, error }) => {
        const message = status === 404 ? 'This target does not exist (it may have been deleted).' : error
        setPage({ loading: false, target: ok ? data : null, error: ok ? null : message })
      })
      .catch(() => {}) // page left mid-request
    return () => leave.abort()
  }, [id])

  return (
    <section className="card" aria-labelledby="target-title">
      <p className="back">
        <Link to="/targets">← All targets</Link>
      </p>
      {page.loading && <p className="hint">Loading target…</p>}
      {page.error && (
        <>
          <h1 id="target-title">Target</h1>
          <p className="message message--error" role="alert">
            {page.error}
          </p>
        </>
      )}
      {page.target && (
        <TargetDetail
          target={page.target}
          onVerified={(target) => setPage({ loading: false, target, error: null })}
        />
      )}
    </section>
  )
}

function TargetDetail({ target, onVerified }) {
  const { verification } = target

  return (
    <>
      <div className="target-head">
        <h1 id="target-title">{target.value}</h1>
        <VerifiedBadge verified={target.verified} />
      </div>
      <p className="hint">
        {target.type === 'ip' ? 'IP address' : 'Domain'} · added {formatDate(target.created_at)}
        {target.verified &&
          ` · verified by ${METHOD_NAMES[target.verification_method] ?? target.verification_method} on ${formatDate(target.verified_at)}`}
      </p>

      <h2>Prove you own it</h2>
      <p className="hint">Do one of these, then press Verify below.</p>

      {verification.dns && (
        <div className="method">
          <h3>DNS: add a TXT record</h3>
          <dl className="values">
            <dt>Name</dt>
            <dd>
              <code>{verification.dns.name}</code>
            </dd>
            <dt>Value</dt>
            <dd>
              <code data-testid="dns-value">{verification.dns.value}</code>
              <CopyButton text={verification.dns.value} label="DNS TXT value" />
            </dd>
          </dl>
          <p className="hint">DNS changes can take a few minutes to show up.</p>
        </div>
      )}

      <div className="method">
        <h3>HTTP: serve a file</h3>
        <dl className="values">
          <dt>URL</dt>
          <dd>
            <code data-testid="http-url">{verification.http.url}</code>
            <CopyButton text={verification.http.url} label="HTTP file URL" />
          </dd>
          <dt>File contents</dt>
          <dd>
            <code data-testid="http-body">{verification.http.body}</code>
            <CopyButton text={verification.http.body} label="file contents" />
          </dd>
        </dl>
        <p className="hint">Plain HTTP on port 80, no redirects, nothing else in the file.</p>
      </div>

      <VerifyForm target={target} onVerified={onVerified} />

      <TargetScans target={target} />

      <TargetIssues targetId={target.id} />
    </>
  )
}

function VerifyForm({ target, onVerified }) {
  const methods = target.verification.dns ? ['dns', 'http'] : ['http']
  const [method, setMethod] = useState('http')
  const [checking, setChecking] = useState(false)
  // { tone: 'ok' | 'pending' | 'error', text }
  const [result, setResult] = useState(null)

  async function onSubmit(event) {
    event.preventDefault()
    setChecking(true)
    setResult(null)
    const res = await apiFetch(`/targets/${encodeURIComponent(target.id)}/verify`, {
      method: 'POST',
      body: { method },
    })
    setChecking(false)

    if (res.ok) {
      onVerified(res.data)
      setResult({ tone: 'ok', text: `Verified via ${METHOD_NAMES[method]}. This target can now be scanned.` })
    } else if (res.status === 422) {
      const where = method === 'dns' ? 'The TXT record' : 'The file'
      setResult({
        tone: 'pending',
        text: `Not found yet. ${where} isn't there or doesn't match the value above. Check it and try again.`,
      })
    } else {
      setResult({ tone: 'error', text: `Could not check: ${res.error}` })
    }
  }

  return (
    <form className="verify" onSubmit={onSubmit}>
      <fieldset>
        <legend>Verify with</legend>
        {methods.map((m) => (
          <label key={m} className="radio">
            <input
              type="radio"
              name="method"
              value={m}
              checked={method === m}
              onChange={() => setMethod(m)}
            />
            {METHOD_NAMES[m]}
          </label>
        ))}
      </fieldset>
      <button type="submit" className="primary" disabled={checking}>
        {checking ? 'Checking…' : 'Verify'}
      </button>
      {result && (
        <p className={`message message--${result.tone}`} role="status" data-testid="verify-result">
          {result.text}
        </p>
      )}
    </form>
  )
}
