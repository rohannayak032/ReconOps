import { resolveTxt } from 'node:dns/promises';
import { isIP } from 'node:net';
// undici is the library behind Node's own fetch. We use it directly because it
// lets us plug in our own DNS lookup (see target-policy.js).
import { Agent, fetch as undiciFetch } from 'undici';
import { STRICT_POLICY, createSafeLookup } from './target-policy.js';

export const VERIFY_PATH = '/.well-known/reconops-verify.txt';
const HTTP_TIMEOUT_MS = 5000;
const MAX_BODY_BYTES = 1024; // the file must be under 1 KB

// The URL the user must serve the token at. IPv6 addresses need [brackets] in a URL.
export function verificationUrl(value) {
  const host = isIP(value) === 6 ? `[${value}]` : value;
  return `http://${host}${VERIFY_PATH}`;
}

/**
 * Check that whoever added `target` controls it.
 *
 * @param {object} target  a targets row (value, type, verification_token, ...)
 * @param {'dns' | 'http'} method
 * @param {object} [deps]
 * @param {object} [deps.policy]  which private targets are allowed (default: none)
 * @param {Function} [deps.resolveTxt]  only for tests: a fake DNS lookup
 * @param {Function} [deps.fetch]  only for tests: a fake fetch
 * @returns {Promise<boolean>} true only if the token was found; never throws
 */
export async function checkOwnership(target, method, deps = {}) {
  const lookup = deps.resolveTxt ?? resolveTxt;
  const get = deps.fetch ?? undiciFetch;
  const policy = deps.policy ?? STRICT_POLICY;

  try {
    if (method === 'dns' && target.type === 'domain') {
      return await checkDns(target, lookup);
    }
    if (method === 'http') {
      return await checkHttp(target, get, policy);
    }
    return false; // unknown method, or dns on an IP
  } catch {
    // DNS failure, timeout, refused connection, bad response...
    // all of these simply mean "not verified".
    return false;
  }
}

// DNS: the domain must have a TXT record "reconops-verify=<token>".
async function checkDns(target, lookup) {
  const expected = `reconops-verify=${target.verification_token}`;
  // resolveTxt gives one array per TXT record, e.g. [['reconops-verify=ab', 'cd']].
  // Long records are split into chunks of up to 255 chars, so join them back up.
  const records = await lookup(target.value);
  return records.some((chunks) => chunks.join('') === expected);
}

// HTTP: the file at the well-known URL must contain exactly the token.
async function checkHttp(target, get, policy) {
  const url = verificationUrl(target.value);

  // An IP in the URL is connected to directly, with no DNS lookup,
  // so check it here. (URL.hostname keeps IPv6 [brackets]; strip them.)
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) !== 0 && !policy.allowsAddress(host)) {
    return false;
  }

  // A hostname is checked inside the connection itself: safeLookup resolves it
  // and refuses private addresses, and the socket connects to exactly that address.
  const dispatcher = new Agent({ connect: { lookup: createSafeLookup(policy) } });
  try {
    const res = await get(url, {
      dispatcher,
      redirect: 'manual', // don't follow redirects: the file must be on this host
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS), // give up after 5 s (body included)
    });
    if (res.status !== 200) {
      return false; // redirects (3xx) land here too
    }

    const body = await readSmallBody(res);
    return body !== null && body.trim() === target.verification_token;
  } finally {
    // Close the connection; we never reuse it.
    dispatcher.destroy().catch(() => {});
  }
}

// Read the response body, but stop as soon as it reaches 1 KB,
// so a huge file can't eat memory. Returns null if it's too big.
async function readSmallBody(res) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size >= MAX_BODY_BYTES) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
