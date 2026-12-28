import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { UnrecoverableError } from 'bullmq';
import { buildNmapArgs, parseNmapXml, runNmap } from './nmap.js';
import { buildNucleiArgs, httpTargets, parseNucleiJsonl, runNuclei } from './nuclei.js';
import { PartialScanError } from './process-scan.js';

const LOAD_TARGET = 'SELECT value, type FROM targets WHERE id = $1';

// Replace this scan's ports with `new_ports` in one statement, so a retry
// always ends with exactly the latest result: upsert the new rows and delete
// old rows that aren't in it any more.
export const SAVE_PORTS = `
  WITH new_ports AS (
    SELECT * FROM unnest($2::int[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[])
      AS t(port, protocol, state, service, product, version)
  ), removed AS (
    DELETE FROM scan_ports old
     WHERE old.scan_id = $1
       AND NOT EXISTS (
         SELECT 1 FROM new_ports n WHERE n.port = old.port AND n.protocol = old.protocol
       )
  )
  INSERT INTO scan_ports (scan_id, port, protocol, state, service, product, version)
  SELECT $1, port, protocol, state, service, product, version FROM new_ports
  ON CONFLICT (scan_id, protocol, port) DO UPDATE
    SET state = EXCLUDED.state,
        service = EXCLUDED.service,
        product = EXCLUDED.product,
        version = EXCLUDED.version`;

// Same idea for findings: after this, the scan's findings are exactly the new
// list. Empty arrays clear them. The conflict target matches the unique index
// on scan_findings (md5 of matched_at, which can be long).
export const SAVE_FINDINGS = `
  WITH new_findings AS (
    SELECT * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[])
      AS t(template_id, name, severity, matched_at, matcher_name, description)
  ), removed AS (
    DELETE FROM scan_findings old
     WHERE old.scan_id = $1
       AND NOT EXISTS (
         SELECT 1 FROM new_findings n
          WHERE n.template_id = old.template_id
            AND n.matcher_name = old.matcher_name
            AND n.matched_at = old.matched_at
       )
  )
  INSERT INTO scan_findings (scan_id, template_id, name, severity, matched_at, matcher_name, description)
  SELECT $1, template_id, name, severity, matched_at, matcher_name, description FROM new_findings
  ON CONFLICT (scan_id, template_id, matcher_name, md5(matched_at)) DO UPDATE
    SET name = EXCLUDED.name,
        severity = EXCLUDED.severity,
        description = EXCLUDED.description`;

/**
 * Pick the one IP address to scan, after checking it against the policy.
 * Nmap is then given this IP (with -n), so DNS can't change in between.
 *
 * @returns {Promise<{ address: string, family: 4 | 6 }>}
 */
export async function resolveScanAddress(target, { policy, lookup = dnsLookup }) {
  if (target.type === 'ip') {
    if (!policy.allowsAddress(target.value)) {
      throw new UnrecoverableError(`${target.value} is a private or reserved address`);
    }
    return { address: target.value, family: isIP(target.value) };
  }
  if (target.type !== 'domain') {
    throw new UnrecoverableError(`can't scan ${target.type} targets`);
  }

  // Every address must pass, not just the one we pick.
  const addresses = await lookup(target.value, { all: true });
  if (addresses.length === 0) {
    throw new Error(`${target.value} did not resolve to any address`);
  }
  const allowed =
    policy.allowsHost(target.value) ||
    addresses.every(({ address }) => policy.allowsAddress(address));
  if (!allowed) {
    throw new UnrecoverableError(`${target.value} resolves to a private or reserved address`);
  }
  // Prefer IPv4: it's what most targets (and the lab) are reachable on.
  return addresses.find((a) => a.family === 4) ?? addresses[0];
}

// Ports as one array per column, for unnest(). Duplicates (same protocol and
// port) are dropped, because one statement can't upsert the same row twice.
export function portColumns(ports) {
  const unique = new Map(ports.map((p) => [`${p.protocol}/${p.port}`, p]));
  const rows = [...unique.values()];
  return ['port', 'protocol', 'state', 'service', 'product', 'version'].map((key) =>
    rows.map((p) => p[key] ?? null),
  );
}

// Findings as one array per column, for unnest(). parseNucleiJsonl has already
// merged repeats, so every row is unique.
export function findingColumns(findings) {
  return ['template_id', 'name', 'severity', 'matched_at', 'matcher_name', 'description'].map((key) =>
    findings.map((f) => f[key] ?? null),
  );
}

// e.g. "2 high, 5 info", most severe first.
function severitySummary(findings) {
  const counts = new Map();
  for (const f of findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  return ['critical', 'high', 'medium', 'low', 'info', 'unknown']
    .filter((s) => counts.has(s))
    .map((s) => `${counts.get(s)} ${s}`)
    .join(', ') || 'none';
}

/**
 * The scan itself, for processScan's `work`: check the target, run Nmap on the
 * checked IP and store the ports, then run Nuclei on the open HTTP(S) ports
 * (same IP, hostname only as the Host header) and store its findings.
 *
 * A Nuclei failure is thrown as a PartialScanError: the ports are already
 * saved, so on the final attempt processScan marks the scan 'partial'.
 */
export function createNmapWork({
  db,
  policy,
  lookup,
  run = runNmap,
  runNucleiScan = runNuclei,
  log = console.log,
}) {
  return async (scan) => {
    const { rows } = await db.query(LOAD_TARGET, [scan.target_id]);
    if (rows.length === 0) {
      throw new UnrecoverableError('target not found');
    }
    const target = rows[0];

    const { address, family } = await resolveScanAddress(target, { policy, lookup });
    log(`scan ${scan.id}: nmap ${target.value} at ${address}`);

    const xml = await run(buildNmapArgs(address, family));
    const ports = parseNmapXml(xml);

    await db.query(SAVE_PORTS, [scan.id, ...portColumns(ports)]);
    log(`scan ${scan.id}: ${ports.length} port(s) recorded`);

    const urls = httpTargets(ports, address, family);
    if (urls.length === 0) {
      await db.query(SAVE_FINDINGS, [scan.id, ...findingColumns([])]);
      log(`scan ${scan.id}: no open HTTP(S) ports, nuclei skipped`);
      return;
    }

    let findings;
    try {
      const hostHeader = target.type === 'domain' ? target.value : null;
      const args = buildNucleiArgs({ urls, hostHeader });
      log(`scan ${scan.id}: nuclei on ${urls.join(' ')}${hostHeader ? ` (Host: ${hostHeader})` : ''}`);
      // Findings point at the hostname, not the internal IP Nuclei connected to.
      findings = parseNucleiJsonl(await runNucleiScan(args), { address, hostname: hostHeader });
    } catch (err) {
      // Old findings from an earlier attempt shouldn't sit next to new ports.
      // Best effort: the scan is about to be retried or marked partial anyway.
      await db.query(SAVE_FINDINGS, [scan.id, ...findingColumns([])]).catch(() => {});
      throw new PartialScanError(`nuclei: ${err.message}`, { cause: err });
    }

    await db.query(SAVE_FINDINGS, [scan.id, ...findingColumns(findings)]);
    log(`scan ${scan.id}: ${findings.length} finding(s) recorded (${severitySummary(findings)})`);
  };
}
