import { useEffect, useState } from 'react'
import { apiFetch, formatDate } from './api.js'
import { Link } from './Link.jsx'
import { navigate } from './router.js'
import { VerifiedBadge } from './VerifiedBadge.jsx'
import './Targets.css'

export function TargetsPage() {
  const [list, setList] = useState({ loading: true, targets: [], error: null })

  useEffect(() => {
    const leave = new AbortController()
    apiFetch('/targets', { signal: leave.signal })
      .then(({ ok, data, error }) => {
        setList({ loading: false, targets: ok ? data : [], error: ok ? null : error })
      })
      .catch(() => {}) // page left mid-request
    return () => leave.abort()
  }, [])

  return (
    <section className="card" aria-labelledby="targets-title">
      <h1 id="targets-title">Targets</h1>
      <p className="hint">
        Add a domain or IP you own, then prove you own it on its page. Only verified targets can be scanned.
      </p>

      <AddTargetForm />

      {list.loading && <p className="hint">Loading targets…</p>}
      {list.error && (
        <p className="message message--error" role="alert">
          Could not load targets: {list.error}
        </p>
      )}
      {!list.loading && !list.error && list.targets.length === 0 && (
        <p className="hint">No targets yet. Add one above.</p>
      )}
      {list.targets.length > 0 && <TargetTable targets={list.targets} />}
    </section>
  )
}

function TargetTable({ targets }) {
  return (
    <table className="data-table">
      <thead>
        <tr>
          <th scope="col">Target</th>
          <th scope="col">Type</th>
          <th scope="col">Ownership</th>
          <th scope="col">Added</th>
        </tr>
      </thead>
      <tbody>
        {targets.map((t) => (
          <tr key={t.id} data-testid={`target-${t.value}`}>
            <td>
              <Link to={`/targets/${t.id}`}>{t.value}</Link>
            </td>
            <td>{t.type === 'ip' ? 'IP' : 'Domain'}</td>
            <td>
              <VerifiedBadge verified={t.verified} />
            </td>
            <td>{formatDate(t.created_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

// Friendlier text for the API errors a user can cause; 400s explain themselves.
function addErrorMessage(status, error) {
  if (status === 409) return 'That target has already been added. Find it in the list below.'
  if (status === 400) return `Can't add this target: ${error}.`
  return `Could not add the target: ${error}`
}

function AddTargetForm() {
  const [value, setValue] = useState('')
  const [type, setType] = useState('domain')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState(null)

  async function onSubmit(event) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    const res = await apiFetch('/targets', { method: 'POST', body: { value, type } })
    setSubmitting(false)
    if (res.ok) {
      navigate(`/targets/${res.data.id}`) // next step: verify ownership
    } else {
      setError(addErrorMessage(res.status, res.error))
    }
  }

  return (
    <form className="add-target" onSubmit={onSubmit}>
      <label className="field field--grow">
        <span>Domain or IP</span>
        <input
          name="value"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={type === 'ip' ? '203.0.113.10' : 'example.com'}
          autoComplete="off"
          spellCheck="false"
          required
        />
      </label>
      <label className="field">
        <span>Type</span>
        <select name="type" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="domain">Domain</option>
          <option value="ip">IP address</option>
        </select>
      </label>
      <button type="submit" className="primary" disabled={submitting}>
        {submitting ? 'Adding…' : 'Add target'}
      </button>
      {error && (
        <p className="message message--error add-target__error" role="alert">
          {error}
        </p>
      )}
    </form>
  )
}
