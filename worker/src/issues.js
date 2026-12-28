import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

// Same caps as the issues table.
const MAX_MATCHED_AT = 2000;

const DEFAULT_PORTS = { 'http:': '80', 'https:': '443' };

// host:port with no scheme, e.g. "172.19.0.3:80" or "[::1]:443".
const HOST_PORT_RE = /^(\[[0-9a-f:.]+\]|[^\s/?#:@[\]]+):(\d{1,5})$/i;

const stripBrackets = (host) => host.replace(/^\[(.*)\]$/, '$1');
const isIpLiteral = (host) => isIP(stripBrackets(host)) !== 0;

/**
 * The host to use for a finding's host. For a domain target, any IP literal is
 * the target itself: the worker only ever points Nuclei at the one IP it
 * resolved and checked for that domain, and Nuclei doesn't follow redirects
 * (-dr), so an IP in a domain target's findings can only be that address.
 * That makes old findings (stored with the IP, which changes when the lab
 * restarts) match new ones (stored with the hostname).
 */
function canonicalHost(host, target) {
  const lower = host.toLowerCase();
  if (target?.type === 'domain' && isIpLiteral(lower)) return String(target.value).toLowerCase();
  return lower;
}

/**
 * matched_at in one canonical spelling, for fingerprints and for display:
 * lower-case scheme and host, the IP of a domain target replaced by its
 * hostname, no default port (:80 on http, :443 on https), no trailing slash on
 * the path, and no user@. Query and fragment are kept.
 *
 * A host:port value (no scheme) gets the same host treatment. Anything else
 * that isn't an http(s) URL is only trimmed.
 *
 * @param {string} matchedAt
 * @param {{ value: string, type: 'domain' | 'ip' }} target
 */
export function normalizeMatchedAt(matchedAt, target) {
  const raw = String(matchedAt ?? '').trim();

  const hostPort = HOST_PORT_RE.exec(raw);
  if (hostPort) return `${canonicalHost(hostPort[1], target)}:${hostPort[2]}`;

  let url;
  try {
    url = new URL(raw);
  } catch {
    return raw;
  }
  if (!Object.hasOwn(DEFAULT_PORTS, url.protocol)) return raw;

  const host = canonicalHost(url.hostname, target);
  // URL already leaves out a default port, but be explicit about it.
  const port = url.port && url.port !== DEFAULT_PORTS[url.protocol] ? `:${url.port}` : '';
  const path = url.pathname.replace(/\/+$/, '');
  return `${url.protocol}//${host}${port}${path}${url.search}${url.hash}`;
}

/** sha256 hex of the parts that make a finding "the same problem". */
export function issueFingerprint(finding, target) {
  const parts = [finding.template_id, finding.matcher_name ?? '', normalizeMatchedAt(finding.matched_at, target)];
  // A newline can't appear in template ids or matcher names, so the joined
  // string can't be read two ways.
  return createHash('sha256').update(parts.join('\n')).digest('hex');
}

const cap = (text, max) => (text.length > max ? `${text.slice(0, max - 3)}...` : text);

/**
 * The scan's findings as issue rows, one per fingerprint. Two findings can
 * normalize to the same issue (e.g. "http://h:80" and "http://h/"); the last
 * one wins, which is fine because they're the same problem.
 */
export function issueRows(findings, target) {
  const byFingerprint = new Map();
  for (const f of findings) {
    byFingerprint.set(issueFingerprint(f, target), {
      template_id: f.template_id,
      matcher_name: f.matcher_name ?? '',
      matched_at: cap(normalizeMatchedAt(f.matched_at, target), MAX_MATCHED_AT),
      name: f.name,
      severity: f.severity,
    });
  }
  return [...byFingerprint].map(([fingerprint, row]) => ({ fingerprint, ...row }));
}

// Timestamps go back to Postgres as text (seen_at, fixed_by), because a JS
// Date would drop the microseconds and break the comparisons below.
//
// Lock the scan and its target: syncs of one target never interleave, and a
// scan is never synced twice at once.
const LOAD_SCAN = `
  SELECT s.id, s.target_id, s.status, s.created_at::text AS seen_at, s.issues_synced_at, t.value, t.type
    FROM scans s JOIN targets t ON t.id = s.target_id
   WHERE s.id = $1
     FOR UPDATE OF s, t`;

const LOAD_FINDINGS = `
  SELECT template_id, matcher_name, matched_at, name, severity
    FROM scan_findings WHERE scan_id = $1 ORDER BY id`;

// A newer done scan of this target that was already synced. If there is one,
// whatever this (older) scan found but that one didn't was fixed by then.
const NEXT_DONE_SCAN = `
  SELECT min(created_at)::text AS fixed_by
    FROM scans
   WHERE target_id = $1 AND status = 'done' AND issues_synced_at IS NOT NULL AND created_at > $2`;

/*
 * Add or update one issue per finding. $1 target, $2 scan id, $3 seen at (the
 * scan's created_at), $4 fixed_by (see NEXT_DONE_SCAN, usually NULL), then one
 * array per column.
 *
 * On conflict, a newer sighting moves last_seen and the details forward, and
 * reopens a fixed issue, unless a newer done scan has already shown it gone
 * (then it stays fixed, as of that scan). An older sighting (a scan that
 * finished late) can only move first_seen back.
 */
export const UPSERT_ISSUES = `
  INSERT INTO issues AS i (
    target_id, fingerprint, template_id, matcher_name, matched_at, name, severity,
    status, first_seen_scan_id, first_seen_at, last_seen_scan_id, last_seen_at, fixed_at
  )
  SELECT $1, f.fingerprint, f.template_id, f.matcher_name, f.matched_at, f.name, f.severity,
         CASE WHEN $4::timestamptz IS NULL THEN 'open' ELSE 'fixed' END,
         $2, $3, $2, $3, $4::timestamptz
    FROM unnest($5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[])
      AS f(fingerprint, template_id, matcher_name, matched_at, name, severity)
  ON CONFLICT (target_id, fingerprint) DO UPDATE SET
    first_seen_scan_id = CASE WHEN EXCLUDED.first_seen_at < i.first_seen_at
                              THEN EXCLUDED.first_seen_scan_id ELSE i.first_seen_scan_id END,
    first_seen_at      = LEAST(i.first_seen_at, EXCLUDED.first_seen_at),
    last_seen_scan_id  = CASE WHEN EXCLUDED.last_seen_at >= i.last_seen_at
                              THEN EXCLUDED.last_seen_scan_id ELSE i.last_seen_scan_id END,
    last_seen_at       = GREATEST(i.last_seen_at, EXCLUDED.last_seen_at),
    matched_at         = CASE WHEN EXCLUDED.last_seen_at >= i.last_seen_at THEN EXCLUDED.matched_at ELSE i.matched_at END,
    name               = CASE WHEN EXCLUDED.last_seen_at >= i.last_seen_at THEN EXCLUDED.name ELSE i.name END,
    severity           = CASE WHEN EXCLUDED.last_seen_at >= i.last_seen_at THEN EXCLUDED.severity ELSE i.severity END,
    status             = CASE WHEN i.status = 'fixed' AND EXCLUDED.last_seen_at > i.fixed_at AND $4::timestamptz IS NULL
                              THEN 'open' ELSE i.status END,
    fixed_at           = CASE WHEN i.status = 'fixed' AND EXCLUDED.last_seen_at > i.fixed_at
                              THEN $4::timestamptz ELSE i.fixed_at END`;

/*
 * A done scan found everything there was to find, so an open issue it didn't
 * see (and that nothing newer saw) is fixed, as of this scan. $1 target,
 * $2 seen at, $3 this scan's fingerprints.
 */
export const FIX_MISSING = `
  UPDATE issues
     SET status = 'fixed', fixed_at = $2
   WHERE target_id = $1 AND status = 'open' AND last_seen_at < $2
     AND NOT (fingerprint = ANY($3::text[]))`;

const MARK_SYNCED = 'UPDATE scans SET issues_synced_at = now() WHERE id = $1';

/**
 * Fold one finished scan's findings into issues, in one transaction:
 *  - every finding becomes (or updates) its issue, and a fixed issue that
 *    shows up again is reopened;
 *  - only a 'done' scan marks open issues it didn't find as fixed. A
 *    'partial' scan (Nuclei failed) may have missed things, so it never does.
 * Does nothing for a scan that isn't done/partial or was already synced.
 *
 * @param {{ connect: () => Promise<object> }} db  a pg.Pool
 * @returns {Promise<{ synced: boolean, issues?: number, fixed?: number }>}
 */
export async function syncScanIssues(db, scanId) {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(LOAD_SCAN, [scanId]);
    const scan = rows[0];
    if (!scan || scan.issues_synced_at || !['done', 'partial'].includes(scan.status)) {
      await client.query('ROLLBACK');
      return { synced: false };
    }
    const target = { value: scan.value, type: scan.type };
    const seenAt = scan.seen_at;

    const findings = (await client.query(LOAD_FINDINGS, [scanId])).rows;
    const issues = issueRows(findings, target);
    const { fixed_by: fixedBy } = (await client.query(NEXT_DONE_SCAN, [scan.target_id, seenAt])).rows[0];

    const columns = ['fingerprint', 'template_id', 'matcher_name', 'matched_at', 'name', 'severity'].map((key) =>
      issues.map((row) => row[key]),
    );
    await client.query(UPSERT_ISSUES, [scan.target_id, scanId, seenAt, fixedBy, ...columns]);

    let fixed = 0;
    if (scan.status === 'done') {
      const result = await client.query(FIX_MISSING, [scan.target_id, seenAt, columns[0]]);
      fixed = result.rowCount;
    }

    await client.query(MARK_SYNCED, [scanId]);
    await client.query('COMMIT');
    return { synced: true, issues: issues.length, fixed };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

const PENDING = `
  SELECT id FROM scans
   WHERE status IN ('done', 'partial') AND issues_synced_at IS NULL
   ORDER BY created_at, id
   LIMIT 100`;

/**
 * Sync every finished scan not synced yet, oldest first. Runs after each scan
 * and at worker startup, which is also the backfill for scans that existed
 * before the issues table. A scan whose sync failed is simply picked up again
 * next time.
 *
 * @returns {Promise<number>} how many scans were synced
 */
export async function syncPendingIssues(db, { log = console.log } = {}) {
  let total = 0;
  for (;;) {
    const { rows } = await db.query(PENDING);
    if (rows.length === 0) return total;
    let progressed = false;
    for (const { id } of rows) {
      const result = await syncScanIssues(db, id);
      if (result.synced) {
        total += 1;
        progressed = true;
        log(`scan ${id}: issues synced (${result.issues} seen, ${result.fixed} fixed)`);
      }
    }
    // Every row was skipped (e.g. another worker synced them meanwhile).
    if (!progressed) return total;
  }
}
