import { execFile as nodeExecFile } from 'node:child_process';
import { scannerProcesses } from './children.js';

// Baked into the image at a pinned version (see worker/Dockerfile). Never updated at runtime.
export const NUCLEI_TEMPLATES_DIR = '/opt/nuclei-templates';

// The whole Nuclei run is killed after 15 minutes, no matter what.
export const NUCLEI_TIMEOUT_MS = 15 * 60 * 1000;
const MAX_OUTPUT_BYTES = 20 * 1024 * 1024;

// Template tags we never run: anything that could knock a service over,
// change data, or spray it with fuzzing payloads.
export const EXCLUDED_TAGS = ['dos', 'intrusive', 'fuzz'];

// Caps for text stored in scan_findings. Template text and URLs come from
// Nuclei and the target, so they could be any length.
export const FIELD_CAPS = {
  template_id: 200,
  name: 500,
  matched_at: 2000,
  matcher_name: 200,
  description: 2000,
};

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];

// A plain DNS hostname: letters, digits, hyphens and dots. Nothing that could
// break out of the "Host: ..." header (no spaces, colons, CR or LF).
const HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;

/**
 * Pick the open TCP ports that speak HTTP(S), as URLs on the checked IP.
 * Nmap calls https "https" (or "http" with tunnel="ssl"); http-proxy, http-alt
 * and friends count too.
 *
 * @param {Array<{ port, protocol, state, service, tunnel }>} ports  from parseNmapXml
 * @param {string} address  the IP Nmap scanned
 * @param {4 | 6} family
 * @returns {string[]} e.g. ['http://172.19.0.3:80']
 */
export function httpTargets(ports, address, family = 4) {
  const host = family === 6 ? `[${address}]` : address;
  const urls = new Set();
  for (const p of ports) {
    if (p.protocol !== 'tcp' || p.state !== 'open' || !p.service) continue;
    const service = p.service.toLowerCase();
    if (!service.startsWith('http')) continue;
    const scheme = service.startsWith('https') || p.tunnel === 'ssl' ? 'https' : 'http';
    urls.add(`${scheme}://${host}:${p.port}`);
  }
  return [...urls];
}

/**
 * The Nuclei command line. Returned as an array: each item reaches Nuclei as
 * one argument, never via a shell.
 *
 * Nuclei connects only to the URLs given, which use the checked IP (no DNS).
 * For a domain target, hostHeader carries the name, sent as the Host header and
 * as TLS SNI. That's the same idea as curl --resolve.
 *
 * @param {{ urls: string[], hostHeader?: string | null, templatesDir?: string }} opts
 */
export function buildNucleiArgs({ urls, hostHeader = null, templatesDir = NUCLEI_TEMPLATES_DIR }) {
  if (!Array.isArray(urls) || urls.length === 0) {
    throw new Error('nuclei needs at least one URL');
  }
  if (hostHeader != null && !HOSTNAME_RE.test(hostHeader)) {
    throw new Error(`not a valid hostname for the Host header: ${String(hostHeader).slice(0, 100)}`);
  }

  return [
    ...urls.flatMap((url) => ['-u', url]),
    '-t', templatesDir, // only the templates baked into the image
    '-dut', // ...and only ones with a valid signature
    '-pt', 'http', // HTTP templates only: no DNS/TCP/SSL/whois probes that could go elsewhere
    '-etags', EXCLUDED_TAGS.join(','),
    '-ni', // no interactsh: no callbacks to outside servers
    '-dr', // don't follow redirects, which could lead off the checked IP
    '-duc', // no update checks or downloads
    '-no-stdin', // read targets only from -u
    '-rl', '50', // at most 50 requests per second
    '-c', '10', // at most 10 templates at once
    '-timeout', '10', // seconds per request
    '-retries', '1',
    '-mhe', '30', // give up on a host after 30 errors
    '-jsonl', // one JSON finding per line on stdout
    '-or', // leave out the raw requests and responses
    '-silent', // findings only on stdout
    '-nc', // no colour codes
    ...(hostHeader ? ['-H', `Host: ${hostHeader}`, '-sni', hostHeader] : []),
  ];
}

const firstLine = (text) => String(text ?? '').split('\n').map((l) => l.trim()).find(Boolean) ?? '';

/**
 * Run Nuclei and resolve with its JSONL output. Uses execFile, so there is no
 * shell and nothing in the arguments can be interpreted as a command.
 */
export function runNuclei(args, { execFile = nodeExecFile, timeoutMs = NUCLEI_TIMEOUT_MS, children = scannerProcesses } = {}) {
  return new Promise((resolve, reject) => {
    const options = {
      timeout: timeoutMs, // hard limit...
      killSignal: 'SIGKILL', // ...enforced with a kill Nuclei can't ignore
      maxBuffer: MAX_OUTPUT_BYTES,
      windowsHide: true,
    };
    const child = execFile('nuclei', args, options, (err, stdout, stderr) => {
      if (!err) return resolve(stdout);

      if (err.code === 'ENOENT') {
        reject(new Error('nuclei is not installed'));
      } else if (err.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        reject(new Error('nuclei output was too large'));
      } else if (children.wasStopped(child)) {
        // Killed by a worker shutdown (see children.js), not a real failure.
        reject(new Error(`nuclei was stopped (${err.signal ?? 'SIGKILL'})`));
      } else if (err.killed || err.signal) {
        reject(new Error(`nuclei timed out after ${Math.round(timeoutMs / 1000)}s and was killed`));
      } else {
        const detail = firstLine(stderr);
        reject(new Error(`nuclei exited with code ${err.code}${detail ? `: ${detail}` : ''}`));
      }
    });
    // Nothing to send. Closing stdin as well as passing -no-stdin.
    child?.stdin?.end();
    // So a shutdown can kill it (see children.js).
    children.track(child);
  });
}

// scheme://host[:port]rest, where host is a name, an IPv4 address or an [IPv6] one.
// No userinfo (user@): such a URL is left alone.
const URL_PARTS_RE = /^(https?:\/\/)(\[[0-9a-f:.]+\]|[^/?#:@\[\]]+)((?::\d*)?(?:[/?#].*)?)$/is;

/**
 * Nuclei reports where it matched as a URL on the IP it connected to, e.g.
 * http://172.18.0.3:80/metrics. For a domain target that's an internal detail;
 * people know the target by its name. This puts the hostname in place of the
 * IP, keeping the scheme, port, path and query exactly as Nuclei wrote them.
 *
 * Anything else comes back unchanged: values that don't parse as an http(s)
 * URL, URLs on some other host, URLs with user@ in them, or a hostname that
 * isn't a plain DNS name.
 *
 * @param {string} matchedAt  from Nuclei
 * @param {string} address  the IP that was scanned (no brackets)
 * @param {string} hostname  the target's domain
 */
export function hostnameUrl(matchedAt, address, hostname) {
  if (typeof matchedAt !== 'string' || !HOSTNAME_RE.test(hostname ?? '')) return matchedAt;
  let parsed;
  try {
    parsed = new URL(matchedAt);
  } catch {
    return matchedAt;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return matchedAt;
  if (parsed.username || parsed.password) return matchedAt;

  const parts = URL_PARTS_RE.exec(matchedAt);
  if (!parts) return matchedAt;
  const [, scheme, host, rest] = parts;
  const scanned = address.includes(':') ? `[${address}]` : address;
  // Compare as the URL parser sees them, so case or an IPv6 spelling can't slip by.
  let sameHost;
  try {
    sameHost = new URL(`http://${host}`).hostname === new URL(`http://${scanned}`).hostname;
  } catch {
    return matchedAt;
  }
  return sameHost ? `${scheme}${hostname.toLowerCase()}${rest}` : matchedAt;
}

const cap = (value, max) => {
  if (value == null) return null;
  const text = String(value);
  return text.length > max ? `${text.slice(0, max - 3)}...` : text;
};

/**
 * Turn Nuclei's JSONL output into findings:
 * [{ template_id, name, severity, matched_at, matcher_name, description }].
 * Long fields are capped, an unknown severity becomes 'unknown', and repeats of
 * the same (template, matcher, matched_at) are merged, keeping the last one.
 * Throws on a line that isn't a Nuclei result, so half a result is never saved.
 *
 * With `address` and `hostname`, matched_at URLs on the scanned IP are shown
 * with the hostname instead (see hostnameUrl), before capping.
 *
 * @param {string} text
 * @param {{ address?: string | null, hostname?: string | null }} [opts]
 */
export function parseNucleiJsonl(text, { address = null, hostname = null } = {}) {
  const findings = new Map();
  const lines = String(text ?? '').split('\n');
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;

    let r;
    try {
      r = JSON.parse(line);
    } catch {
      throw new Error(`nuclei output line ${i + 1} is not JSON: ${line.slice(0, 100)}`);
    }
    const templateId = r?.['template-id'];
    const rawMatchedAt = r?.['matched-at'] ?? r?.host;
    if (typeof templateId !== 'string' || !templateId || typeof rawMatchedAt !== 'string' || !rawMatchedAt) {
      throw new Error(`nuclei output line ${i + 1} is not a finding: ${line.slice(0, 100)}`);
    }

    const matchedAt = address && hostname ? hostnameUrl(rawMatchedAt, address, hostname) : rawMatchedAt;
    const severity = String(r.info?.severity ?? '').toLowerCase();
    const finding = {
      template_id: cap(templateId, FIELD_CAPS.template_id),
      name: cap(r.info?.name ?? templateId, FIELD_CAPS.name),
      severity: SEVERITIES.includes(severity) ? severity : 'unknown',
      matched_at: cap(matchedAt, FIELD_CAPS.matched_at),
      // Which check in the template matched (e.g. which missing header). Some
      // templates name an extractor instead. '' rather than null, so it can be
      // part of the unique key.
      matcher_name: cap(r['matcher-name'] ?? r['extractor-name'] ?? '', FIELD_CAPS.matcher_name),
      description: cap(r.info?.description?.trim() || null, FIELD_CAPS.description),
    };
    findings.set(`${finding.template_id}\n${finding.matcher_name}\n${finding.matched_at}`, finding);
  });
  return [...findings.values()];
}
