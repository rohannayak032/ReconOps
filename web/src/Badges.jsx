// Badges for values that come from the API. The class name always comes from
// these fixed maps, never from the value itself, so an unexpected string can't
// pick a CSS class; it just gets the neutral look.

const SCAN_STATUS = {
  queued: { label: 'Queued', tone: 'unknown' },
  running: { label: 'Running', tone: 'info' },
  done: { label: 'Done', tone: 'ok' },
  partial: { label: 'Partial', tone: 'pending' },
  failed: { label: 'Failed', tone: 'error' },
}

const SEVERITY = {
  critical: { label: 'Critical', tone: 'critical' },
  high: { label: 'High', tone: 'high' },
  medium: { label: 'Medium', tone: 'medium' },
  low: { label: 'Low', tone: 'low' },
  info: { label: 'Info', tone: 'info' },
  unknown: { label: 'Unknown', tone: 'unknown' },
}

export function ScanStatusBadge({ status }) {
  const s = Object.hasOwn(SCAN_STATUS, status) ? SCAN_STATUS[status] : { label: String(status), tone: 'unknown' }
  return (
    <span className={`badge badge--${s.tone}`} data-testid="scan-status">
      {s.label}
    </span>
  )
}

export function SeverityBadge({ severity }) {
  const s = Object.hasOwn(SEVERITY, severity) ? SEVERITY[severity] : SEVERITY.unknown
  return <span className={`badge badge--${s.tone}`}>{s.label}</span>
}
