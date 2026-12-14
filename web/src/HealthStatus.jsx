import { useHealth } from './useHealth.js'
import './HealthStatus.css'

const OVERALL = {
  loading: { label: 'Checking…', tone: 'unknown' },
  ok: { label: 'OK', tone: 'ok' },
  degraded: { label: 'Degraded', tone: 'error' },
  unreachable: { label: 'API unreachable', tone: 'error' },
}

const SERVICES = [
  ['postgres', 'Postgres'],
  ['redis', 'Redis'],
]

function StatusDot({ tone }) {
  return <span className={`dot dot--${tone}`} aria-hidden="true" />
}

export function HealthStatus(props) {
  const { state, checks, error, checkedAt } = useHealth(props)
  const overall = OVERALL[state]

  return (
    <section className="health" aria-labelledby="health-title">
      <h1 id="health-title">System status</h1>

      <div className={`overall overall--${overall.tone}`} role="status" aria-live="polite">
        <StatusDot tone={overall.tone} />
        <span className="overall__label" data-testid="overall">{overall.label}</span>
        {error && <span className="overall__reason">({error})</span>}
      </div>

      <ul className="services">
        {SERVICES.map(([key, name]) => (
          <li key={key} className="service" data-testid={`service-${key}`} data-status={checks[key]}>
            <StatusDot tone={checks[key]} />
            <span className="service__name">{name}</span>
            <span className={`service__status service__status--${checks[key]}`}>{checks[key]}</span>
          </li>
        ))}
      </ul>

      <p className="checked-at">
        {checkedAt ? `Last checked ${checkedAt.toLocaleTimeString()}` : 'Not checked yet'}
        {' · refreshes every 5s'}
      </p>
    </section>
  )
}
