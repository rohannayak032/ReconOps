import { execFile as nodeExecFile } from 'node:child_process';
import { scannerProcesses } from './children.js';
import { XMLParser } from 'fast-xml-parser';

// Nmap gets 5 minutes per host; the process is killed at 6 no matter what.
export const NMAP_TIMEOUT_MS = 6 * 60 * 1000;
const MAX_OUTPUT_BYTES = 10 * 1024 * 1024;

/**
 * The Nmap command line for one already-checked IP address.
 * Returned as an array: each item reaches Nmap as one argument, never via a shell.
 */
export function buildNmapArgs(address, family = 4) {
  return [
    '-sT', // TCP connect scan: a normal connection, works without root
    '-sV', // detect the service and version on open ports
    '--unprivileged', // never try raw sockets
    '-F', // the 100 most common ports (--top-ports is broken in Nmap 7.992)
    '-Pn', // skip the "is it up?" ping: we know it exists, and pings are often blocked
    '-n', // no DNS: scan exactly this IP, which we already checked
    '-T4', // faster timing, fine for a target you own
    '--max-retries', '2',
    '--host-timeout', '5m',
    '--noninteractive', // no keyboard input (we have no terminal)
    '-oX', '-', // XML report on stdout
    ...(family === 6 ? ['-6'] : []),
    // Last. It's a checked IP address, so it can't be mistaken for an option.
    address,
  ];
}

// First line of a message, for short error text (never a stack trace).
const firstLine = (text) => String(text ?? '').split('\n').map((l) => l.trim()).find(Boolean) ?? '';

/**
 * Run Nmap and resolve with its XML output. Uses execFile, so there is no shell
 * and nothing in the arguments can be interpreted as a command.
 */
export function runNmap(args, { execFile = nodeExecFile, timeoutMs = NMAP_TIMEOUT_MS, children = scannerProcesses } = {}) {
  return new Promise((resolve, reject) => {
    const options = {
      timeout: timeoutMs, // hard limit...
      killSignal: 'SIGKILL', // ...enforced with a kill Nmap can't ignore
      maxBuffer: MAX_OUTPUT_BYTES,
      windowsHide: true,
    };
    const child = execFile('nmap', args, options, (err, stdout, stderr) => {
      if (!err) return resolve(stdout);

      if (err.code === 'ENOENT') {
        reject(new Error('nmap is not installed'));
      } else if (err.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        reject(new Error('nmap output was too large'));
      } else if (children.wasStopped(child)) {
        // Killed by a worker shutdown (see children.js), not a real failure.
        reject(new Error(`nmap was stopped (${err.signal ?? 'SIGKILL'})`));
      } else if (err.killed || err.signal) {
        reject(new Error(`nmap timed out after ${Math.round(timeoutMs / 1000)}s and was killed`));
      } else {
        const detail = firstLine(stderr);
        reject(new Error(`nmap exited with code ${err.code}${detail ? `: ${detail}` : ''}`));
      }
    });
    // So a shutdown can kill it (see children.js).
    children.track(child);
  });
}

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  parseAttributeValue: false, // keep strings; we convert the port number ourselves
  htmlEntities: true, // decode &#xa; and friends in error messages
  // Always give arrays for these, even when Nmap reports just one.
  isArray: (name) => name === 'host' || name === 'port',
});

const PROTOCOLS = new Set(['tcp', 'udp', 'sctp']);

/**
 * Turn Nmap's XML report into a list of ports:
 * [{ port, protocol, state, service, product, version, tunnel }].
 * Ports Nmap only counts in a summary (e.g. "99 closed") aren't listed.
 * Throws if the XML isn't a finished Nmap report.
 */
export function parseNmapXml(xml) {
  let doc;
  try {
    doc = parser.parse(xml);
  } catch (err) {
    throw new Error(`could not parse nmap XML: ${firstLine(err.message)}`);
  }

  const run = doc?.nmaprun;
  if (!run || typeof run !== 'object') {
    throw new Error('nmap output is not an nmap XML report');
  }
  const finished = run.runstats?.finished;
  if (!finished) {
    throw new Error('nmap report is incomplete (no runstats)');
  }
  if (finished['@_exit'] === 'error') {
    throw new Error(`nmap reported an error: ${firstLine(finished['@_errormsg']) || 'unknown'}`);
  }

  const ports = [];
  for (const host of run.host ?? []) {
    for (const p of host.ports?.port ?? []) {
      const port = Number(p['@_portid']);
      const protocol = p['@_protocol'];
      const state = p.state?.['@_state'];
      if (!Number.isInteger(port) || port < 1 || port > 65535 || !PROTOCOLS.has(protocol) || !state) {
        throw new Error(`unexpected port entry in nmap XML: ${JSON.stringify(p).slice(0, 200)}`);
      }
      ports.push({
        port,
        protocol,
        state,
        service: p.service?.['@_name'] ?? null,
        product: p.service?.['@_product'] ?? null,
        version: p.service?.['@_version'] ?? null,
        // "ssl" when the service runs inside TLS (e.g. https shows as http + ssl).
        // Used to pick http:// or https:// for Nuclei; not stored.
        tunnel: p.service?.['@_tunnel'] ?? null,
      });
    }
  }
  return ports;
}
