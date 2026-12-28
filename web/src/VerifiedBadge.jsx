export function VerifiedBadge({ verified }) {
  return (
    <span className={`badge ${verified ? 'badge--ok' : 'badge--unknown'}`}>
      {verified ? 'Verified' : 'Unverified'}
    </span>
  )
}
