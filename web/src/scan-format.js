// Most severe first. Must match the severities the worker stores.
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'unknown']

/** `value` as a link target if it's an absolute http(s) URL, else null. */
export function safeHttpUrl(value) {
  if (typeof value !== 'string') return null
  try {
    const url = new URL(value)
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : null
  } catch {
    return null
  }
}

export function formatDuration(ms) {
  if (!(ms >= 0)) return ''
  const total = Math.round(ms / 1000)
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  if (h > 0) return `${h} h ${m} min`
  if (m > 0) return `${m} min ${s} s`
  return `${s} s`
}

function rank(severity) {
  const i = SEVERITY_ORDER.indexOf(severity)
  return i === -1 ? SEVERITY_ORDER.length : i
}

/** Most severe first; Array.prototype.sort is stable, so ties keep the API's order. */
export function sortFindings(findings) {
  return [...findings].sort((a, b) => rank(a.severity) - rank(b.severity))
}
