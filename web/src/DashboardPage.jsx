import { useEffect, useState } from 'react'
import { apiFetch, formatDate } from './api.js'
import { ScanStatusBadge, SeverityBadge } from './Badges.jsx'
import { Link } from './Link.jsx'
import { SEVERITY_ORDER } from './scan-format.js'
import './Targets.css'

const STATUS_ORDER = ['queued', 'running', 'done', 'partial', 'failed']

export function DashboardPage() {
  const [page, setPage] = useState({ loading: true, data: null, error: null })

  useEffect(() => {
    const leave = new AbortController()
    apiFetch('/dashboard', { signal: leave.signal })
      .then(({ ok, data, error }) => setPage({ loading: false, data: ok ? data : null, error: ok ? null : error }))
      .catch(() => {}) // page left mid-request
    return () => leave.abort()
  }, [])

  return (
    <section className="card" aria-labelledby="dashboard-title">
      <h1 id="dashboard-title">Dashboard</h1>
      {page.loading && <p className="hint">Loading…</p>}
      {page.error && (
        <p className="message message--error" role="alert">
          Could not load the dashboard: {page.error}
        </p>
      )}
      {page.data && <Dashboard data={page.data} />}
    </section>
  )
}

function Dashboard({ data }) {
  const { targets, scans, findings, recent_scans: recent } = data

  return (
    <>
      <div className="stats">
        <div className="stat" data-testid="stat-targets">
          <span className="stat__label">Targets</span>
          <span className="stat__value">{targets.total}</span>
          <span className="hint">
            {targets.verified} verified · <Link to="/targets">manage</Link>
          </span>
        </div>
        <div className="stat" data-testid="stat-scans">
          <span className="stat__label">Scans</span>
          <span className="stat__value">{scans.total}</span>
          <span className="stat__breakdown">
            {STATUS_ORDER.filter((s) => scans.by_status[s] > 0).map((s) => (
              <span key={s} className="stat__pair">
                <ScanStatusBadge status={s} /> {scans.by_status[s]}
              </span>
            ))}
            {scans.total === 0 && <span className="hint">none yet</span>}
          </span>
        </div>
        <div className="stat" data-testid="stat-findings">
          <span className="stat__label">Findings</span>
          <span className="stat__value">{findings.total}</span>
          <span className="hint">
            from the latest scan of {findings.scans_counted} target{findings.scans_counted === 1 ? '' : 's'}
          </span>
        </div>
      </div>

      <h2>Findings by severity</h2>
      <SeverityBar counts={findings.by_severity} total={findings.total} />

      <h2>Recent scans</h2>
      {recent.length === 0 ? (
        <p className="hint">
          No scans yet. Open a verified <Link to="/targets">target</Link> to start one.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="data-table" aria-label="Recent scans">
            <thead>
              <tr>
                <th scope="col">Target</th>
                <th scope="col">Status</th>
                <th scope="col">Started</th>
                <th scope="col">Finished</th>
                <th scope="col">
                  <span className="visually-hidden">Details</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {recent.map((s) => (
                <tr key={s.id} data-testid="recent-scan">
                  <td>
                    <Link to={`/targets/${s.target_id}`}>{s.target_value}</Link>
                  </td>
                  <td>
                    <ScanStatusBadge status={s.status} />
                  </td>
                  <td>{formatDate(s.created_at)}</td>
                  <td>{s.finished_at ? formatDate(s.finished_at) : <span className="muted">—</span>}</td>
                  <td>
                    <Link to={`/scans/${s.id}`}>View</Link>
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

/**
 * One horizontal bar split by severity. Drawn in SVG with width attributes
 * (not inline styles), so it works under the strict Content-Security-Policy.
 */
function SeverityBar({ counts, total }) {
  if (total === 0) return <p className="hint">No findings on the latest scans.</p>

  // Each segment starts where the ones before it end.
  const present = SEVERITY_ORDER.filter((s) => counts[s] > 0)
  const widths = present.map((s) => (counts[s] / total) * 100)
  const segments = present.map((s, i) => ({
    severity: s,
    width: widths[i],
    x: widths.slice(0, i).reduce((a, b) => a + b, 0),
  }))
  const summary = SEVERITY_ORDER.filter((s) => counts[s] > 0)
    .map((s) => `${counts[s]} ${s}`)
    .join(', ')

  return (
    <div className="sevbar">
      <svg className="sevbar__bar" viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label={`Findings: ${summary}`}>
        {segments.map((seg) => (
          <rect key={seg.severity} className={`sev-fill--${seg.severity}`} x={seg.x} y="0" width={seg.width} height="10" />
        ))}
      </svg>
      <ul className="sevbar__legend">
        {SEVERITY_ORDER.map((s) => (
          <li key={s} data-testid={`severity-${s}`} className={counts[s] > 0 ? '' : 'muted'}>
            <SeverityBadge severity={s} /> <span className="sevbar__count">{counts[s]}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
