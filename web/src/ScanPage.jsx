import { useEffect, useState } from 'react'
import { apiFetch, formatDate } from './api.js'
import { ScanStatusBadge, SeverityBadge } from './Badges.jsx'
import { Link } from './Link.jsx'
import { formatDuration, safeHttpUrl, sortFindings } from './scan-format.js'
import { useScan } from './useScan.js'
import './Targets.css'

// Everything in a scan's ports and findings comes from Nmap and Nuclei, which
// report what the scanned server sent back. It is untrusted: it is only ever
// rendered as JSX text (React escapes it), never as HTML.

/** @param {{ id: string, intervalMs?: number }} props  a scan id (the router only passes UUIDs) */
export function ScanPage({ id, intervalMs }) {
  const { scan, error, notFound, polling, checkedAt } = useScan(id, { intervalMs })

  return (
    <section className="card card--wide" aria-labelledby="scan-title">
      <p className="back">
        {scan ? <Link to={`/targets/${scan.target_id}`}>← Back to target</Link> : <Link to="/">← All targets</Link>}
      </p>

      {!scan && !error && <p className="hint">Loading scan…</p>}
      {notFound && (
        <>
          <h1 id="scan-title">Scan</h1>
          <p className="message message--error" role="alert">
            This scan does not exist (it may have been deleted).
          </p>
        </>
      )}
      {!scan && error && !notFound && (
        <p className="message message--error" role="alert">
          Could not load the scan: {error}. Trying again…
        </p>
      )}

      {scan && !notFound && <ScanDetail scan={scan} polling={polling} refreshError={error} checkedAt={checkedAt} />}
    </section>
  )
}

function TargetName({ targetId }) {
  const [value, setValue] = useState(null)
  useEffect(() => {
    const leave = new AbortController()
    apiFetch(`/targets/${encodeURIComponent(targetId)}`, { signal: leave.signal })
      .then((res) => res.ok && setValue(res.data.value))
      .catch(() => {})
    return () => leave.abort()
  }, [targetId])
  return value ? ` of ${value}` : ''
}

function ScanDetail({ scan, polling, refreshError, checkedAt }) {
  const running = !scan.finished_at && scan.started_at
  // While running, "so far" means up to the last poll.
  const end = scan.finished_at ? new Date(scan.finished_at) : checkedAt
  const duration = scan.started_at && end ? formatDuration(end - new Date(scan.started_at)) : ''
  const openPorts = scan.ports.filter((p) => p.state === 'open')
  const findings = sortFindings(scan.findings)

  return (
    <>
      <div className="target-head">
        <h1 id="scan-title">
          Scan
          <TargetName targetId={scan.target_id} />
        </h1>
        <ScanStatusBadge status={scan.status} />
      </div>
      <p className="hint" data-testid="poll-state">
        {polling ? 'Updating every 3 seconds…' : 'Scan finished. No longer updating.'}
      </p>
      {refreshError && (
        <p className="message message--pending" role="status">
          Could not refresh: {refreshError}. Trying again…
        </p>
      )}

      <dl className="facts">
        <dt>Queued</dt>
        <dd>{formatDate(scan.created_at)}</dd>
        <dt>Started</dt>
        <dd>{scan.started_at ? formatDate(scan.started_at) : <span className="muted">not yet</span>}</dd>
        <dt>Finished</dt>
        <dd>{scan.finished_at ? formatDate(scan.finished_at) : <span className="muted">not yet</span>}</dd>
        {duration && (
          <>
            <dt>{running ? 'Running for' : 'Took'}</dt>
            <dd>{duration}</dd>
          </>
        )}
      </dl>

      {scan.failure_reason && (
        <p className={`message ${scan.status === 'failed' ? 'message--error' : 'message--pending'}`} data-testid="failure-reason">
          {scan.status === 'partial' ? 'Some results are missing: ' : 'Failed: '}
          {scan.failure_reason}
        </p>
      )}

      <h2>Open ports ({openPorts.length})</h2>
      {openPorts.length === 0 ? (
        <p className="hint">{polling ? 'None found yet.' : 'No open ports found.'}</p>
      ) : (
        <div className="table-wrap">
          <table className="data-table" aria-label="Open ports">
            <thead>
              <tr>
                <th scope="col">Port</th>
                <th scope="col">Protocol</th>
                <th scope="col">Service</th>
                <th scope="col">Product</th>
                <th scope="col">Version</th>
              </tr>
            </thead>
            <tbody>
              {openPorts.map((p) => (
                <tr key={`${p.protocol}/${p.port}`}>
                  <td>{p.port}</td>
                  <td>{p.protocol}</td>
                  <td>{p.service ?? ''}</td>
                  <td>{p.product ?? ''}</td>
                  <td>{p.version ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h2>Findings ({findings.length})</h2>
      {findings.length === 0 ? (
        <p className="hint">{polling ? 'None yet.' : 'No findings.'}</p>
      ) : (
        <div className="table-wrap">
          <table className="data-table findings" aria-label="Findings">
            <thead>
              <tr>
                <th scope="col">Severity</th>
                <th scope="col">Finding</th>
                <th scope="col">Matched at</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f, i) => (
                // Findings have no id; template + matcher + URL is unique per scan.
                <tr key={`${f.template_id}\n${f.matcher_name}\n${f.matched_at}\n${i}`} data-testid="finding">
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="wrap">
                    <div>{f.name}</div>
                    <div className="hint">
                      {f.template_id}
                      {f.matcher_name && ` · ${f.matcher_name}`}
                    </div>
                    {f.description && (
                      <details>
                        <summary>Description</summary>
                        <p>{f.description}</p>
                      </details>
                    )}
                  </td>
                  <td className="wrap">
                    <MatchedAt value={f.matched_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function MatchedAt({ value }) {
  const href = safeHttpUrl(value)
  if (!href) return <span>{value}</span>
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {value}
    </a>
  )
}
