import { useEffect, useState } from 'react'
import { apiFetch, formatDate } from './api.js'
import { ScanStatusBadge } from './Badges.jsx'
import { Link } from './Link.jsx'
import { navigate } from './router.js'

export const RECENT_SCANS = 10

// Friendlier text for the errors POST /scans can give.
function startErrorMessage(status, error) {
  if (status === 403) return "This target isn't verified yet. Prove you own it above, then start a scan."
  if (status === 404) return 'This target no longer exists.'
  return `Could not start the scan: ${error}`
}

/** "Start scan" plus the target's most recent scans. */
export function TargetScans({ target }) {
  const [list, setList] = useState({ loading: true, scans: [], error: null })
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState(null)

  useEffect(() => {
    const leave = new AbortController()
    apiFetch(`/targets/${encodeURIComponent(target.id)}/scans`, { signal: leave.signal })
      .then(({ ok, data, error }) => {
        setList({ loading: false, scans: ok ? data : [], error: ok ? null : error })
      })
      .catch(() => {}) // page left mid-request
    return () => leave.abort()
  }, [target.id])

  async function startScan() {
    setStarting(true)
    setStartError(null)
    const res = await apiFetch('/scans', { method: 'POST', body: { targetId: target.id } })
    setStarting(false)
    if (res.ok) {
      navigate(`/scans/${res.data.id}`)
    } else {
      setStartError(startErrorMessage(res.status, res.error))
    }
  }

  const recent = list.scans.slice(0, RECENT_SCANS)

  return (
    <>
      <h2>Scans</h2>
      <div className="scan-actions">
        <button type="button" className="primary" onClick={startScan} disabled={starting || !target.verified}>
          {starting ? 'Starting…' : 'Start scan'}
        </button>
        {!target.verified && <span className="hint">Verify ownership first to enable scanning.</span>}
        {startError && (
          <p className="message message--error" role="alert">
            {startError}
          </p>
        )}
      </div>

      {list.loading && <p className="hint">Loading scans…</p>}
      {list.error && (
        <p className="message message--error" role="alert">
          Could not load scans: {list.error}
        </p>
      )}
      {!list.loading && !list.error && list.scans.length === 0 && <p className="hint">No scans yet.</p>}
      {recent.length > 0 && (
        <table className="data-table" aria-label="Recent scans">
          <thead>
            <tr>
              <th scope="col">Started</th>
              <th scope="col">Status</th>
              <th scope="col">Finished</th>
              <th scope="col">
                <span className="visually-hidden">Details</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {recent.map((scan) => (
              <tr key={scan.id} data-testid={`scan-${scan.id}`}>
                <td>{formatDate(scan.created_at)}</td>
                <td>
                  <ScanStatusBadge status={scan.status} />
                </td>
                <td>{scan.finished_at ? formatDate(scan.finished_at) : <span className="muted">—</span>}</td>
                <td>
                  <Link to={`/scans/${scan.id}`}>View</Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list.scans.length > RECENT_SCANS && (
        <p className="hint">
          Showing the latest {RECENT_SCANS} of {list.scans.length} scans.
        </p>
      )}
    </>
  )
}
