import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { checkOwnership } from '../src/verify.js';
import { createTargetPolicy } from '../src/target-policy.js';

const TOKEN = '0123456789abcdef0123456789abcdef'; // gitleaks:allow (dummy test token, not a secret)
const domain = { value: 'example.com', type: 'domain', verification_token: TOKEN };
const ipv4 = { value: '93.184.215.14', type: 'ip', verification_token: TOKEN };
const ipv6 = { value: '2606:4700:4700::1111', type: 'ip', verification_token: TOKEN };

// Fake resolveTxt: returns `records` (or throws them) and remembers the name asked for.
function fakeDns(records) {
  const fn = async (name) => {
    fn.names.push(name);
    if (records instanceof Error) throw records;
    return records;
  };
  fn.names = [];
  return fn;
}

// Fake fetch: answers with `respond()` and remembers each url and its options.
function fakeFetch(respond) {
  const fn = async (url, opts) => {
    fn.calls.push({ url, opts });
    return respond();
  };
  fn.calls = [];
  return fn;
}

const neverCalled = async () => {
  throw new Error('should not be called');
};

// ---- DNS ----

test('dns: true when a TXT record matches', async () => {
  const resolveTxt = fakeDns([['v=spf1 -all'], [`reconops-verify=${TOKEN}`]]);

  assert.equal(await checkOwnership(domain, 'dns', { resolveTxt, fetch: neverCalled }), true);
  assert.deepEqual(resolveTxt.names, ['example.com']);
});

test('dns: joins a record split into chunks', async () => {
  const resolveTxt = fakeDns([['reconops-verify=', TOKEN.slice(0, 10), TOKEN.slice(10)]]);

  assert.equal(await checkOwnership(domain, 'dns', { resolveTxt }), true);
});

const dnsMisses = [
  ['no TXT records', []],
  ['a different token', [['reconops-verify=ffffffffffffffffffffffffffffffff']]],
  ['the token without the prefix', [[TOKEN]]],
  ['the token with extra text', [[`reconops-verify=${TOKEN}x`]]],
  ['prefix and token in separate records', [['reconops-verify='], [TOKEN]]],
];

for (const [label, records] of dnsMisses) {
  test(`dns: false with ${label}`, async () => {
    assert.equal(await checkOwnership(domain, 'dns', { resolveTxt: fakeDns(records) }), false);
  });
}

test('dns: false when the lookup fails (e.g. ENOTFOUND)', async () => {
  const err = Object.assign(new Error('queryTxt ENOTFOUND'), { code: 'ENOTFOUND' });

  assert.equal(await checkOwnership(domain, 'dns', { resolveTxt: fakeDns(err) }), false);
});

test('dns: false for an ip target, without a lookup', async () => {
  assert.equal(await checkOwnership(ipv4, 'dns', { resolveTxt: neverCalled }), false);
});

// ---- HTTP ----

test('http: true when the file holds the token, and uses the right url and options', async () => {
  const fetch = fakeFetch(() => new Response(TOKEN));

  assert.equal(await checkOwnership(domain, 'http', { fetch, resolveTxt: neverCalled }), true);

  assert.equal(fetch.calls.length, 1);
  const { url, opts } = fetch.calls[0];
  assert.equal(url, 'http://example.com/.well-known/reconops-verify.txt');
  assert.equal(opts.redirect, 'manual');
  assert.ok(opts.signal instanceof AbortSignal, 'should pass a timeout signal');
  assert.ok(opts.dispatcher, 'should connect through the address-checking dispatcher');
});

test('http: trims whitespace around the token', async () => {
  const fetch = fakeFetch(() => new Response(`  ${TOKEN}\r\n`));

  assert.equal(await checkOwnership(domain, 'http', { fetch }), true);
});

test('http: works for an ipv4 target', async () => {
  const fetch = fakeFetch(() => new Response(TOKEN));

  assert.equal(await checkOwnership(ipv4, 'http', { fetch }), true);
  assert.equal(fetch.calls[0].url, 'http://93.184.215.14/.well-known/reconops-verify.txt');
});

test('http: puts an ipv6 target in brackets', async () => {
  const fetch = fakeFetch(() => new Response(TOKEN));

  assert.equal(await checkOwnership(ipv6, 'http', { fetch }), true);
  assert.equal(fetch.calls[0].url, 'http://[2606:4700:4700::1111]/.well-known/reconops-verify.txt');
});

const httpMisses = [
  ['a wrong token', () => new Response('ffffffffffffffffffffffffffffffff')],
  ['the token plus more text', () => new Response(`${TOKEN} and more`)],
  ['an empty body', () => new Response('')],
  ['a 404', () => new Response(TOKEN, { status: 404 })],
  ['a 500', () => new Response(TOKEN, { status: 500 })],
  ['a redirect (not followed)', () => new Response(null, {
    status: 302, headers: { location: 'http://evil.example/token.txt' },
  })],
  ['a body of 1 KB or more', () => new Response(TOKEN + ' '.repeat(1024))],
];

for (const [label, respond] of httpMisses) {
  test(`http: false with ${label}`, async () => {
    assert.equal(await checkOwnership(domain, 'http', { fetch: fakeFetch(respond) }), false);
  });
}

test('http: true for a body just under 1 KB', async () => {
  const body = TOKEN + ' '.repeat(1023 - TOKEN.length); // 1023 bytes
  const fetch = fakeFetch(() => new Response(body));

  assert.equal(await checkOwnership(domain, 'http', { fetch }), true);
});

test('http: false when the request fails (refused, DNS, ...)', async () => {
  const fetch = async () => {
    throw new TypeError('fetch failed');
  };

  assert.equal(await checkOwnership(domain, 'http', { fetch }), false);
});

test('http: false when the request times out', async () => {
  const fetch = async () => {
    throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  };

  assert.equal(await checkOwnership(domain, 'http', { fetch }), false);
});

test('http: false when the body stream errors mid-read', async () => {
  const body = new ReadableStream({
    pull(controller) {
      controller.error(new Error('connection reset'));
    },
  });
  const fetch = fakeFetch(() => new Response(body));

  assert.equal(await checkOwnership(domain, 'http', { fetch }), false);
});

// ---- anything else ----

test('false for an unknown method, without any network call', async () => {
  const deps = { resolveTxt: neverCalled, fetch: neverCalled };

  assert.equal(await checkOwnership(domain, 'smtp', deps), false);
});

// ---- SSRF protection ----

const privateIps = ['127.0.0.1', '10.0.0.5', '169.254.169.254', '100.64.1.1', '::1', 'fd00::1'];

for (const ip of privateIps) {
  test(`http: false for private ip ${ip}, without any request`, async () => {
    const target = { value: ip, type: 'ip', verification_token: TOKEN };

    assert.equal(await checkOwnership(target, 'http', { fetch: neverCalled }), false);
  });
}

test('http: an allow-listed private ip is fetched', async () => {
  const target = { value: '192.168.56.10', type: 'ip', verification_token: TOKEN };
  const fetch = fakeFetch(() => new Response(TOKEN));
  const policy = createTargetPolicy('192.168.56.10');

  assert.equal(await checkOwnership(target, 'http', { fetch, policy }), true);
  assert.equal(fetch.calls[0].url, 'http://192.168.56.10/.well-known/reconops-verify.txt');
});

// Real sockets, no fakes: a local server that serves the token and counts hits.
// Target values carry the port here only because the test server isn't on port 80.
function withLocalServer(fn) {
  return async () => {
    let hits = 0;
    const server = http.createServer((_req, res) => {
      hits += 1;
      res.end(TOKEN);
    });
    await new Promise((resolve) => server.listen(0, resolve)); // all interfaces, v4 + v6
    const { port } = server.address();
    try {
      await fn(port, () => hits);
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

const target = (value) => ({ value, type: 'domain', verification_token: TOKEN });

test('real http: a hostname resolving to loopback is refused before connecting', withLocalServer(async (port, hits) => {
  assert.equal(await checkOwnership(target(`localhost:${port}`), 'http'), false);
  assert.equal(hits(), 0, 'the request must never reach the server');
}));

test('real http: a loopback IP literal is refused before connecting', withLocalServer(async (port, hits) => {
  assert.equal(await checkOwnership(target(`127.0.0.1:${port}`), 'http'), false);
  assert.equal(hits(), 0);
}));

test('real http: an allow-listed hostname is checked normally', withLocalServer(async (port, hits) => {
  const policy = createTargetPolicy('localhost');

  assert.equal(await checkOwnership(target(`localhost:${port}`), 'http', { policy }), true);
  assert.equal(hits(), 1);
}));

test('real http: allow-listed IPs work behind a hostname', withLocalServer(async (port, hits) => {
  // localhost may resolve to both of these, depending on the OS.
  const policy = createTargetPolicy('127.0.0.1,::1');

  assert.equal(await checkOwnership(target(`localhost:${port}`), 'http', { policy }), true);
  assert.equal(hits(), 1);
}));

test('real http: an allow-listed IP literal is checked normally', withLocalServer(async (port, hits) => {
  const policy = createTargetPolicy('127.0.0.1');

  assert.equal(await checkOwnership(target(`127.0.0.1:${port}`), 'http', { policy }), true);
  assert.equal(hits(), 1);
}));
