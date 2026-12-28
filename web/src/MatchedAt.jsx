import { safeHttpUrl } from './scan-format.js'

/**
 * Where Nuclei matched. The text comes from the scanned server, so it is only
 * ever shown as text, and only becomes a link for an absolute http(s) URL.
 */
export function MatchedAt({ value }) {
  const href = safeHttpUrl(value)
  if (!href) return <span>{value}</span>
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {value}
    </a>
  )
}
