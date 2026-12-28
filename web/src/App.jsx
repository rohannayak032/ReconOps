import { DashboardPage } from './DashboardPage.jsx'
import { HealthStatus } from './HealthStatus.jsx'
import { Link } from './Link.jsx'
import { usePath } from './router.js'
import { ScanPage } from './ScanPage.jsx'
import { TargetDetailPage } from './TargetDetailPage.jsx'
import { TargetsPage } from './TargetsPage.jsx'

// Only UUIDs match, so nothing else from the URL ever reaches an API path.
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
const TARGET_PATH = new RegExp(`^/targets/(${UUID})/?$`, 'i')
const SCAN_PATH = new RegExp(`^/scans/(${UUID})/?$`, 'i')

function pageFor(path) {
  if (path === '/') return { nav: '/', page: <DashboardPage /> }
  if (path === '/targets' || path === '/targets/') return { nav: '/targets', page: <TargetsPage /> }
  if (path === '/status' || path === '/status/') return { nav: '/status', page: <HealthStatus /> }
  const target = TARGET_PATH.exec(path)
  if (target) {
    const id = target[1].toLowerCase()
    // key: a fresh page (and fresh state) for each target.
    return { nav: '/targets', page: <TargetDetailPage key={id} id={id} /> }
  }
  const scan = SCAN_PATH.exec(path)
  if (scan) {
    const id = scan[1].toLowerCase()
    return { nav: '/targets', page: <ScanPage key={id} id={id} /> }
  }
  return { nav: null, page: <NotFound /> }
}

function NotFound() {
  return (
    <section className="card">
      <h1>Page not found</h1>
      <p className="hint">
        <Link to="/">Go to the dashboard</Link>
      </p>
    </section>
  )
}

export default function App() {
  const { nav, page } = pageFor(usePath())

  return (
    <>
      <nav className="nav" aria-label="Main">
        <span className="nav__brand">ReconOps</span>
        <Link to="/" aria-current={nav === '/' ? 'page' : undefined}>
          Dashboard
        </Link>
        <Link to="/targets" aria-current={nav === '/targets' ? 'page' : undefined}>
          Targets
        </Link>
        <Link to="/status" aria-current={nav === '/status' ? 'page' : undefined}>
          Status
        </Link>
      </nav>
      <main>{page}</main>
    </>
  )
}
