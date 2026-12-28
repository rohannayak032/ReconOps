import { useEffect, useState } from 'react'
import { apiFetch, formatDate } from './api.js'
import { SeverityBadge } from './Badges.jsx'
import { Link } from './Link.jsx'
import { MatchedAt } from './MatchedAt.jsx'

const STATUS = {
  open: { label: 'Open', tone: 'error' },
  fixed: { label: 'Fixed', tone: 'ok' },
}

function IssueStatusBadge({ status }) {
  const s = Object.hasOwn(STATUS, status) ? STATUS[status] : { label: String(status), tone: 'unknown' }
  return (
    <span className={`badge badge--${s.tone}`} data-testid="issue-status">
      {s.label}
    </span>
  )
}

function SeenAt({ at, scanId }) {
  if (!at) return <span className="muted">—</span>
  return scanId ? <Link to={`/scans/${scanId}`}>{formatDate(at)}</Link> : <span>{formatDate(at)}</span>
}

/**
 * The target's issues: each problem once, however many scans found it. The
 * API sends open ones first, then by severity. Everything that came from
 * Nuclei (name, template, matched at) is shown as text only.
 */
export function TargetIssues({ targetId }) {
  const [list, setList] = useState({ loading: true, issues: [], error: null })

  useEffect(() => {
    const leave = new AbortController()
    apiFetch(`/targets/${encodeURIComponent(targetId)}/issues`, { signal: leave.signal })
      .then(({ ok, data, error }) => setList({ loading: false, issues: ok ? data : [], error: ok ? null : error }))
      .catch(() => {}) // page left mid-request
    return () => leave.abort()
  }, [targetId])

  const open = list.issues.filter((i) => i.status === 'open').length
  const fixed = list.issues.length - open

  return (
    <>
      <h2>
        Issues{' '}
        {!list.loading && !list.error && (
          <span className="muted" data-testid="issue-counts">
            ({open} open, {fixed} fixed)
          </span>
        )}
      </h2>
      <p className="hint">
        Each problem once, across all scans of this target. A done scan that no longer finds it marks it fixed.
      </p>

      {list.loading && <p className="hint">Loading issues…</p>}
      {list.error && (
        <p className="message message--error" role="alert">
          Could not load issues: {list.error}
        </p>
      )}
      {!list.loading && !list.error && list.issues.length === 0 && (
        <p className="hint">No issues yet. They appear here after a scan finishes.</p>
      )}
      {list.issues.length > 0 && (
        <div className="table-wrap">
          <table className="data-table findings" aria-label="Issues">
            <thead>
              <tr>
                <th scope="col">Status</th>
                <th scope="col">Severity</th>
                <th scope="col">Issue</th>
                <th scope="col">First seen</th>
                <th scope="col">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {list.issues.map((issue) => (
                <tr key={issue.id} data-testid="issue" className={issue.status === 'fixed' ? 'row--fixed' : undefined}>
                  <td>
                    <IssueStatusBadge status={issue.status} />
                    {issue.fixed_at && <div className="hint">{formatDate(issue.fixed_at)}</div>}
                  </td>
                  <td>
                    <SeverityBadge severity={issue.severity} />
                  </td>
                  <td className="wrap">
                    <div>{issue.name}</div>
                    <div className="hint">
                      {issue.template_id}
                      {issue.matcher_name && ` · ${issue.matcher_name}`}
                    </div>
                    <div className="hint">
                      <MatchedAt value={issue.matched_at} />
                    </div>
                  </td>
                  <td>
                    <SeenAt at={issue.first_seen_at} scanId={issue.first_seen_scan_id} />
                  </td>
                  <td>
                    <SeenAt at={issue.last_seen_at} scanId={issue.last_seen_scan_id} />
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
