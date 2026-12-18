import { lookup as dnsLookup } from 'node:dns';
import { BlockList, isIP } from 'node:net';

// Addresses ReconOps must never connect to: anything that isn't a normal
// public internet address. This stops users from pointing the HTTP check
// at our own server, our private network, or cloud metadata (169.254.169.254).
//
// Two separate lists: Node's BlockList also matches IPv4 addresses against
// IPv6 rules (as ::ffff:a.b.c.d), so one shared list would block all of IPv4.
const blockedV4 = new BlockList();
const blockedV6 = new BlockList();

// IPv4 (IANA special-purpose ranges).
for (const [net, bits] of [
  ['0.0.0.0', 8], //        "this network"
  ['10.0.0.0', 8], //       private
  ['100.64.0.0', 10], //    carrier-grade NAT (CGNAT)
  ['127.0.0.0', 8], //      loopback
  ['169.254.0.0', 16], //   link-local, incl. cloud metadata 169.254.169.254
  ['172.16.0.0', 12], //    private
  ['192.0.0.0', 24], //     IETF protocol assignments
  ['192.0.2.0', 24], //     documentation (TEST-NET-1)
  ['192.88.99.0', 24], //   old 6to4 relay
  ['192.168.0.0', 16], //   private
  ['198.18.0.0', 15], //    benchmarking
  ['198.51.100.0', 24], //  documentation (TEST-NET-2)
  ['203.0.113.0', 24], //   documentation (TEST-NET-3)
  ['224.0.0.0', 4], //      multicast
  ['240.0.0.0', 4], //      reserved, incl. broadcast 255.255.255.255
]) {
  blockedV4.addSubnet(net, bits, 'ipv4');
}

// IPv6: only global unicast (2000::/3) is public, so block everything else.
// That covers ::1 loopback, :: unspecified, ::ffff:0:0/96 IPv4-mapped,
// 64:ff9b::/96 NAT64, fc00::/7 unique-local, fe80::/10 link-local and ff00::/8 multicast.
for (const [net, bits] of [
  ['::', 3], //        0000-1fff
  ['4000::', 2], //    4000-7fff
  ['8000::', 1], //    8000-ffff
  // Special ranges inside 2000::/3:
  ['2001::', 23], //   IETF protocol assignments, incl. Teredo 2001::/32
  ['2001:db8::', 32], // documentation
  ['2002::', 16], //   6to4 (can wrap a private IPv4 address)
  ['3fff::', 20], //   documentation
]) {
  blockedV6.addSubnet(net, bits, 'ipv6');
}

// True if `address` (an IP string) is private, reserved or otherwise not public.
export function isBlockedAddress(address) {
  const version = isIP(address);
  if (version === 0) return true; // not an IP at all: refuse to be safe
  return version === 4 ? blockedV4.check(address, 'ipv4') : blockedV6.check(address, 'ipv6');
}

/**
 * Which targets may be reached. `allowList` is ALLOWED_PRIVATE_TARGETS:
 * comma-separated hostnames and IPs the operator trusts, e.g. for a local lab.
 * Empty (the default) means no exceptions.
 */
export function createTargetPolicy(allowList = '') {
  const allowed = new Set(
    allowList
      .split(',')
      .map((entry) => entry.trim().toLowerCase())
      .filter(Boolean),
  );

  return {
    // An IP is OK if it's public, or explicitly allowed.
    allowsAddress: (address) => allowed.has(address.toLowerCase()) || !isBlockedAddress(address),
    // A hostname on the list may resolve to anything, private included.
    allowsHost: (hostname) => allowed.has(hostname.toLowerCase()),
  };
}

/**
 * A replacement for dns.lookup to give to the HTTP client. The client calls it
 * to turn a hostname into the address it then connects to, so checking here
 * means we check the exact address used. A second, separate lookup could get a
 * different answer (DNS rebinding); this one can't.
 */
export function createSafeLookup(policy, lookup = dnsLookup) {
  return (hostname, options, callback) => {
    if (typeof options === 'function') {
      callback = options;
      options = {};
    }
    // Always ask for every address, so none can slip past the check.
    lookup(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) return callback(err);

      const ok =
        policy.allowsHost(hostname) ||
        addresses.every(({ address }) => policy.allowsAddress(address));
      if (!ok || addresses.length === 0) {
        const blockedErr = new Error(`${hostname} resolves to a private or reserved address`);
        blockedErr.code = 'EBLOCKED';
        return callback(blockedErr);
      }

      // The caller asked for either a list or a single address.
      if (options.all) return callback(null, addresses);
      return callback(null, addresses[0].address, addresses[0].family);
    });
  };
}

// No exceptions: what you get if nothing is configured.
export const STRICT_POLICY = createTargetPolicy('');
