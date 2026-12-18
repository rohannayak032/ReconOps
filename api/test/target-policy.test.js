import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSafeLookup, createTargetPolicy, isBlockedAddress } from '../src/target-policy.js';

// ---- isBlockedAddress ----

const blockedAddresses = [
  ['0.0.0.0', 'this network'],
  ['10.1.2.3', 'private 10/8'],
  ['100.64.0.1', 'CGNAT'],
  ['100.127.255.254', 'CGNAT (top)'],
  ['127.0.0.1', 'loopback'],
  ['127.255.255.254', 'loopback (top)'],
  ['169.254.169.254', 'cloud metadata'],
  ['169.254.0.1', 'link-local'],
  ['172.16.0.1', 'private 172.16/12'],
  ['172.31.255.255', 'private 172.16/12 (top)'],
  ['192.0.0.8', 'IETF protocol assignments'],
  ['192.0.2.1', 'TEST-NET-1'],
  ['192.88.99.1', '6to4 relay'],
  ['192.168.1.1', 'private 192.168/16'],
  ['198.18.0.1', 'benchmarking'],
  ['198.51.100.1', 'TEST-NET-2'],
  ['203.0.113.7', 'TEST-NET-3'],
  ['224.0.0.1', 'multicast'],
  ['239.255.255.250', 'multicast (SSDP)'],
  ['240.0.0.1', 'reserved'],
  ['255.255.255.255', 'broadcast'],
  ['::', 'IPv6 unspecified'],
  ['::1', 'IPv6 loopback'],
  ['::ffff:127.0.0.1', 'IPv4-mapped loopback'],
  ['::ffff:169.254.169.254', 'IPv4-mapped metadata'],
  ['::ffff:8.8.8.8', 'IPv4-mapped (even public)'],
  ['64:ff9b::a9fe:a9fe', 'NAT64'],
  ['fc00::1', 'unique-local'],
  ['fd12:3456::1', 'unique-local'],
  ['fe80::1', 'link-local'],
  ['ff02::1', 'multicast'],
  ['2001::1', 'Teredo'],
  ['2001:db8::1', 'documentation'],
  ['2002:7f00:1::1', '6to4'],
  ['3fff::1', 'documentation'],
  ['not-an-ip', 'not an IP'],
];

for (const [address, label] of blockedAddresses) {
  test(`blocks ${address} (${label})`, () => {
    assert.equal(isBlockedAddress(address), true);
  });
}

const publicAddresses = [
  '1.1.1.1',
  '8.8.8.8',
  '93.184.215.14',
  '100.63.255.255', // just below CGNAT
  '100.128.0.0', // just above CGNAT
  '172.15.255.255', // just below 172.16/12
  '172.32.0.0', // just above 172.16/12
  '223.255.255.255', // just below multicast
  '2606:4700:4700::1111',
  '2a00:1450:4001:80b::200e',
  '2001:4860:4860::8888', // in 2001::/16 but outside 2001::/23
];

for (const address of publicAddresses) {
  test(`allows public ${address}`, () => {
    assert.equal(isBlockedAddress(address), false);
  });
}

// ---- createTargetPolicy (ALLOWED_PRIVATE_TARGETS) ----

test('policy: empty allow list blocks private and allows public', () => {
  const policy = createTargetPolicy('');

  assert.equal(policy.allowsAddress('192.168.1.10'), false);
  assert.equal(policy.allowsAddress('8.8.8.8'), true);
  assert.equal(policy.allowsHost('lab.example.test'), false);
});

test('policy: listed IPs and hostnames are allowed, others still blocked', () => {
  const policy = createTargetPolicy(' 192.168.56.10 , Lab.Example.Test,,FD00::5 ');

  assert.equal(policy.allowsAddress('192.168.56.10'), true);
  assert.equal(policy.allowsAddress('fd00::5'), true);
  assert.equal(policy.allowsAddress('192.168.56.11'), false);
  assert.equal(policy.allowsHost('lab.example.test'), true);
  assert.equal(policy.allowsHost('LAB.example.test'), true);
  assert.equal(policy.allowsHost('other.example.test'), false);
});

test('policy: missing env var means no exceptions', () => {
  const policy = createTargetPolicy(undefined);

  assert.equal(policy.allowsAddress('127.0.0.1'), false);
});

// ---- createSafeLookup ----

// Fake dns.lookup that answers with fixed addresses and records the options.
function fakeLookup(addresses) {
  const fn = (hostname, options, callback) => {
    fn.calls.push({ hostname, options });
    if (addresses instanceof Error) return callback(addresses);
    return callback(null, addresses);
  };
  fn.calls = [];
  return fn;
}

// Run a safe lookup and turn its callback into a promise of { err, args }.
function runLookup(safeLookup, hostname, options) {
  return new Promise((resolve) => {
    safeLookup(hostname, options, (err, ...args) => resolve({ err, args }));
  });
}

const PUBLIC = [{ address: '93.184.215.14', family: 4 }];
const PRIVATE = [{ address: '10.0.0.5', family: 4 }];

test('safe lookup: passes a public address through (single-address form)', async () => {
  const dns = fakeLookup(PUBLIC);
  const lookup = createSafeLookup(createTargetPolicy(''), dns);

  const { err, args } = await runLookup(lookup, 'example.com', {});

  assert.equal(err, null);
  assert.deepEqual(args, ['93.184.215.14', 4]);
  assert.equal(dns.calls[0].options.all, true, 'should always resolve every address');
});

test('safe lookup: passes public addresses through (all: true form)', async () => {
  const both = [...PUBLIC, { address: '2606:4700:4700::1111', family: 6 }];
  const lookup = createSafeLookup(createTargetPolicy(''), fakeLookup(both));

  const { err, args } = await runLookup(lookup, 'example.com', { all: true });

  assert.equal(err, null);
  assert.deepEqual(args, [both]);
});

test('safe lookup: also accepts (hostname, callback) with no options', async () => {
  const lookup = createSafeLookup(createTargetPolicy(''), fakeLookup(PUBLIC));

  const result = await new Promise((resolve) => {
    lookup('example.com', (err, address) => resolve({ err, address }));
  });

  assert.equal(result.err, null);
  assert.equal(result.address, '93.184.215.14');
});

test('safe lookup: refuses a hostname that resolves to a private address', async () => {
  const lookup = createSafeLookup(createTargetPolicy(''), fakeLookup(PRIVATE));

  const { err } = await runLookup(lookup, 'rebind.example.com', {});

  assert.equal(err.code, 'EBLOCKED');
});

test('safe lookup: refuses if any one address is private', async () => {
  const mixed = [...PUBLIC, { address: '169.254.169.254', family: 4 }];
  const lookup = createSafeLookup(createTargetPolicy(''), fakeLookup(mixed));

  const { err } = await runLookup(lookup, 'example.com', { all: true });

  assert.equal(err.code, 'EBLOCKED');
});

test('safe lookup: refuses an empty answer', async () => {
  const lookup = createSafeLookup(createTargetPolicy(''), fakeLookup([]));

  const { err } = await runLookup(lookup, 'example.com', {});

  assert.equal(err.code, 'EBLOCKED');
});

test('safe lookup: passes DNS errors through', async () => {
  const notFound = Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
  const lookup = createSafeLookup(createTargetPolicy(''), fakeLookup(notFound));

  const { err } = await runLookup(lookup, 'nope.example.com', {});

  assert.equal(err.code, 'ENOTFOUND');
});

test('safe lookup: an allow-listed hostname may resolve to a private address', async () => {
  const lookup = createSafeLookup(createTargetPolicy('lab.example.test'), fakeLookup(PRIVATE));

  const { err, args } = await runLookup(lookup, 'lab.example.test', {});

  assert.equal(err, null);
  assert.deepEqual(args, ['10.0.0.5', 4]);
});

test('safe lookup: an allow-listed IP is allowed behind any hostname', async () => {
  const lookup = createSafeLookup(createTargetPolicy('10.0.0.5'), fakeLookup(PRIVATE));

  const { err } = await runLookup(lookup, 'box.example.com', {});

  assert.equal(err, null);
});
