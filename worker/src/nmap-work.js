import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { UnrecoverableError } from 'bullmq';
import { buildNmapArgs, parseNmapXml, runNmap } from './nmap.js';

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

/**
 * The scan itself, for processScan's `work`: check the target, run Nmap on the
 * checked IP, and store the ports it found.
 */
export function createNmapWork({ db, policy, lookup, run = runNmap, log = console.log }) {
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
  };
}
