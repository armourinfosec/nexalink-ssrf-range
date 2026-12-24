// safe-fetch.js and clients.js, in the connectors image with no network at all, a resolver of its own on
// 127.0.0.1:53 and unprivileged low ports (./nexalink test, suite "Shared request library: Node"):
//
//   docker run --rm --network none --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 ... \
//     node --test --test-reporter=tap /opt/nexalink/lib/tests/safe-fetch.test.js
//
// The real policy refuses loopback, so the fetch tests use a policy that allows 127.0.0.0/8 except 127.0.0.1
// ("internal"), with listeners on 127.0.0.1, 127.0.0.2 and 127.0.0.3. The real policy is tested on its own.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const dgram = require('node:dgram');
const dns = require('node:dns');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const sf = require(path.join(__dirname, '..', 'safe-fetch.js'));
const clients = require(path.join(__dirname, '..', 'clients.js'));
const { safeFetch, checkUrl, FetchRefused, USER_MESSAGE, makePolicy, loadPolicy } = sf;
const { unwrap, ipv6Bytes } = sf._internal;

const POLICY_FILE = [process.env.NEXALINK_POLICY, '/opt/nexalink/policy.json', path.join(__dirname, '..', '..', 'policy.json')]
  .find((p) => p && fs.existsSync(p));
const POLICY_DATA = JSON.parse(fs.readFileSync(POLICY_FILE, 'utf8'));
const testPolicy = (over = {}) => makePolicy({ ...POLICY_DATA, allow_networks: ['127.0.0.0/8'],
  deny_addresses: ['127.0.0.1'], connect_timeout_s: 2, total_timeout_s: 4, max_bytes: 4096, ...over });
const POL = testPolicy();
const REAL = loadPolicy(POLICY_FILE, '203.0.113');

// -- listeners -------------------------------------------------------------------------------------------------------
const SEEN = [];
function site(req, res) {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const addr = req.socket.localAddress.replace(/^::ffff:/, ''); const port = req.socket.localPort;
    SEEN.push({ method: req.method, path: req.url, headers: req.headers, body, server: addr, port });
    const p = req.url.split('/');
    const send = (status, data = '', type = 'text/plain', extra = {}) => {
      const buf = Buffer.from(data);
      res.writeHead(status, { 'Content-Type': type, 'Content-Length': buf.length, ...extra });
      res.end(req.method === 'HEAD' ? undefined : buf);
    };
    if (req.url.startsWith('/redirect/')) return send(Number(p[2]), '', 'text/plain', { Location: decodeURIComponent(p.slice(3).join('/')) });
    if (req.url.startsWith('/hop/')) {
      const n = Number(p[2]);
      return n > 0 ? send(302, '', 'text/plain', { Location: `/hop/${n - 1}` }) : send(200, 'end of the chain');
    }
    if (req.url.startsWith('/big/')) return send(200, 'a'.repeat(Number(p[2])));
    if (req.url.startsWith('/stream/')) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end('b'.repeat(Number(p[2])));            // chunked: no Content-Length
    }
    if (req.url.startsWith('/ctype/')) return send(200, 'typed', decodeURIComponent(p[2]));
    if (req.url.startsWith('/status/')) return send(Number(p[2]), 'status page');
    if (req.url.startsWith('/slow/')) { setTimeout(() => send(200, 'late'), Number(p[2]) * 1000); return undefined; }
    return send(200, `${req.method} ${req.url} via ${addr}:${port}${body.length ? ` body=${body}` : ''}`);
  });
}

// -- an authoritative resolver on 127.0.0.1:53 ----------------------------------------------------------------------
const ZONE = {
  'ok.test': { A: ['127.0.0.2'] },
  'ok3.test': { A: ['127.0.0.3'] },
  'internal.test': { A: ['127.0.0.1'] },
  'mixed.test': { A: ['127.0.0.2', '127.0.0.1'] },
  'dual.test': { A: ['127.0.0.2'], AAAA: ['::1'] },
  'mapped.test': { AAAA: ['::ffff:127.0.0.1'] },
  'mapped-ok.test': { AAAA: ['::ffff:127.0.0.2'] },
  'v6.test': { AAAA: ['::1'] },
  'nat64.test': { AAAA: ['64:ff9b::7f00:2'] },
  'metadata.test': { A: ['169.254.169.254'] },
};
const QUERIES = {};
const TYPES = { 1: 'A', 28: 'AAAA' };

function dnsAnswer(msg) {
  let off = 12; const labels = [];
  while (msg[off] !== 0) { labels.push(msg.subarray(off + 1, off + 1 + msg[off]).toString()); off += msg[off] + 1; }
  off += 1;
  const qtype = msg.readUInt16BE(off);
  const question = msg.subarray(12, off + 4);
  const name = labels.join('.').toLowerCase();
  const type = TYPES[qtype] || String(qtype);
  QUERIES[`${name}/${type}`] = (QUERIES[`${name}/${type}`] || 0) + 1;
  let rcode = 0; let values = [];
  if (name.endsWith('.rebind.test')) {
    if (type === 'A') values = [QUERIES[`${name}/A`] === 1 ? '127.0.0.2' : '127.0.0.1'];
  } else if (ZONE[name]) {
    values = ZONE[name][type] || [];
  } else {
    rcode = 3;
  }
  const answers = values.map((v) => {
    const rdata = type === 'A' ? Buffer.from(v.split('.').map(Number)) : ipv6Bytes(v);
    const rr = Buffer.alloc(12);
    rr.writeUInt16BE(0xc00c, 0); rr.writeUInt16BE(qtype, 2); rr.writeUInt16BE(1, 4); rr.writeUInt32BE(0, 6);
    rr.writeUInt16BE(rdata.length, 10);
    return Buffer.concat([rr, rdata]);
  });
  const header = Buffer.alloc(12);
  header.writeUInt16BE(msg.readUInt16BE(0), 0);
  header.writeUInt16BE(0x8000 | 0x0400 | (msg.readUInt16BE(2) & 0x0100) | 0x0080 | rcode, 2);
  header.writeUInt16BE(1, 4); header.writeUInt16BE(answers.length, 6);
  return Buffer.concat([header, question, ...answers]);
}

const servers = [];
let resolver;
test.before(async () => {
  for (const [addr, port] of [['127.0.0.1', 80], ['127.0.0.2', 80], ['127.0.0.3', 80], ['127.0.0.2', 8080]]) {
    const s = http.createServer(site);
    await new Promise((resolve) => s.listen(port, addr, resolve));
    servers.push(s);
  }
  resolver = dgram.createSocket('udp4');
  resolver.on('message', (msg, rinfo) => resolver.send(dnsAnswer(msg), rinfo.port, rinfo.address));
  await new Promise((resolve) => resolver.bind(53, '127.0.0.1', resolve));
});
test.after(() => { for (const s of servers) s.close(); resolver.close(); });
test.beforeEach(() => { SEEN.length = 0; });

const hits = (server) => SEEN.filter((s) => s.server === server);

async function refused(url, reason, pol = POL, opts = {}) {
  await assert.rejects(safeFetch(url, { policy: pol, ...opts }), (e) => {
    assert.ok(e instanceof FetchRefused, `${url}: ${e}`);
    assert.strictEqual(e.reason, reason, `${url}: ${e.reason} (${e.detail})`);
    assert.strictEqual(e.message, USER_MESSAGE);
    assert.strictEqual(String(e), USER_MESSAGE);
    return true;
  });
}

const redirect = (code, target, host = 'ok.test') => `http://${host}/redirect/${code}/${encodeURIComponent(target)}`;

// == the real policy ===================================================================================================
test('the real policy allows the simulated internet', () => {
  for (const a of ['203.0.113.10', '203.0.113.1', '203.0.113.254', '::ffff:203.0.113.10', '::ffff:cb00:710a']) {
    assert.ok(REAL.allowsAddress(a), a);
  }
});

test('the real policy refuses everything else, after unwrapping', () => {
  for (const a of ['203.0.113.40', '203.0.113.101', '203.0.113.104', '203.0.113.107', '127.0.0.1', '127.0.0.2',
    '0.0.0.0', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '192.0.2.1', '198.51.100.10',
    '224.0.0.1', '240.0.0.1', '255.255.255.255', '8.8.8.8', '::', '::1', 'fe80::1', 'fd00::1', 'ff02::1', '2001:db8::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', '::127.0.0.1', '::a9fe:a9fe', '64:ff9b::7f00:1',
    '64:ff9b::a9fe:a9fe', '2002:7f00:1::', '2002:a9fe:a9fe::', '2001:0:4136:e378:8000:63bf:80ff:fffe',
    '64:ff9b::cb00:710a', '2002:cb00:710a::', '::cb00:710a', 'fe80::1%eth0', 'not-an-address', '']) {
    assert.ok(!REAL.allowsAddress(a), a);
  }
});

test('the real policy values and content types', () => {
  assert.deepStrictEqual(REAL.schemes, ['http', 'https']);
  assert.deepStrictEqual(REAL.ports, [80, 443, 8080]);
  assert.strictEqual(REAL.maxRedirects, 3); assert.strictEqual(REAL.connectTimeoutS, 5);
  assert.strictEqual(REAL.totalTimeoutS, 10); assert.strictEqual(REAL.maxBytes, 2097152);
  assert.ok(REAL.allowsContentType('image', 'image/png') && !REAL.allowsContentType('image', 'text/html'));
  assert.ok(REAL.allowsContentType('generic', 'x/y') && REAL.allowsContentType('feed', 'application/rss+xml; charset=utf-8'));
  const other = loadPolicy(POLICY_FILE, '198.51.100');
  assert.ok(other.allowsAddress('198.51.100.10') && !other.allowsAddress('198.51.100.40') && !other.allowsAddress('203.0.113.10'));
  assert.strictEqual(loadPolicy().allowNetworks[0], REAL.allowNetworks[0]);
});

test('the real policy refuses internal destinations before connecting', async () => {
  for (const url of ['http://127.0.0.1/', 'http://127.0.0.2/', 'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:169.254.169.254]/', 'http://[fd00:ec2::254]/', 'http://metadata.test/', 'http://ok.test/']) {
    await refused(url, 'address', REAL);
  }
  assert.deepStrictEqual(SEEN, []);
  const { parts, ip } = await checkUrl('http://203.0.113.10:8080/feed.xml', { policy: REAL });
  assert.strictEqual(ip, '203.0.113.10'); assert.strictEqual(parts.port, 8080);
  await assert.rejects(checkUrl('http://203.0.113.10:6379/', { policy: REAL }), (e) => e.reason === 'port');
});

test('unwrap every embedding', () => {
  const cases = [['::ffff:127.0.0.1', '127.0.0.1'], ['::127.0.0.1', '127.0.0.1'], ['64:ff9b::7f00:1', '127.0.0.1'],
    ['2002:7f00:1::', '127.0.0.1'], ['2002:a9fe:a9fe:1234::1', '169.254.169.254'],
    ['2001:0:4136:e378:8000:63bf:80ff:fffe', '127.0.0.1'], ['10.1.2.3', '10.1.2.3'], ['::1', '::1'], ['::', '::']];
  for (const [a, inner] of cases) assert.strictEqual(unwrap(a).address, inner, a);
  assert.strictEqual(unwrap('example.com'), null); assert.strictEqual(unwrap('127.1'), null);
});

// == R1 ==================================================================================================================
const R1_CASES = [
  ['http://user:pass@ok.test/', 'userinfo'], ['http://ok.test@127.0.0.1/', 'userinfo'], ['http://@ok.test/', 'userinfo'],
  ['http://ok.test%40127.0.0.1/', 'host'], ['http://ok.test\\@127.0.0.1/', 'parse'], ['http:\\\\ok.test\\', 'parse'],
  ['http://ok.test/\r\nX-Injected: 1', 'parse'], ['http://ok.test/a b', 'parse'], ['http://ok.test/\t', 'parse'],
  [' http://ok.test/', 'parse'], ['http://ok.test/\x00', 'parse'], ['http://ök.test/', 'parse'], ['http://127。0。0。1/', 'parse'],
  ['http:///path', 'host'], ['http://:80/', 'host'], ['http://', 'host'],
  ['http://%31%32%37.0.0.1/', 'host'], ['http://%6f%6b.test/', 'host'],
  ['http://2130706433/', 'host'], ['http://0177.0.0.1/', 'host'], ['http://0x7f.0.0.1/', 'host'], ['http://0x7f000001/', 'host'],
  ['http://127.1/', 'host'], ['http://017700000001/', 'host'], ['http://0/', 'host'], ['http://127.0.0.01/', 'host'],
  ['http://127.0.0.256/', 'host'], ['http://1.2.3.4.5/', 'host'], ['http://2852039166/', 'host'], ['http://169.254.43518/', 'host'],
  ['http://ok.test./', 'host'], ['http://127.0.0.2./', 'host'], ['http://ok..test/', 'host'], ['http://ok_test/', 'host'],
  ['http://[::1/', 'parse'], ['http://[::1%25eth0]/', 'host'], ['http://[not-v6]/', 'host'], ['http://[127.0.0.2]/', 'host'],
  ['http://ok.test:81/', 'port'], ['http://ok.test:22/', 'port'], ['http://ok.test:0/', 'port'], ['http://ok.test:99999/', 'port'],
  ['http://ok.test:+80/', 'port'], ['http://ok.test:80a/', 'port'], ['http://ok.test:/', 'port'], ['http://ok.test:0080/', 'port'],
  ['file:///etc/passwd', 'scheme'], ['file:/etc/passwd', 'scheme'], ['FILE:///etc/passwd', 'scheme'],
  ['gopher://ok.test:80/_x', 'scheme'], ['GOPHER://ok.test/_x', 'scheme'], ['dict://ok.test:80/info', 'scheme'],
  ['ftp://ok.test/', 'scheme'], ['ldap://ok.test/', 'scheme'], ['data:text/plain,hi', 'scheme'], ['javascript:alert(1)', 'scheme'],
  ['ws://ok.test/', 'scheme'], ['blob:http://ok.test/x', 'scheme'], ['//ok.test/', 'parse'], ['ok.test', 'parse'], ['', 'parse'],
  [`http://ok.test/${'a'.repeat(2100)}`, 'parse'],
];

test('R1 refuses ambiguous and foreign URLs before any lookup or connection', async () => {
  for (const [url, reason] of R1_CASES) await refused(url, reason);
  assert.deepStrictEqual(SEEN, []);
});

test('R1 the request is built from the parsed parts', async () => {
  const r = await safeFetch('HTTP://OK.TEST/a/b?x=1&y=%2F#fragment', { policy: POL });
  const seen = hits('127.0.0.2')[0];
  assert.strictEqual(seen.path, '/a/b?x=1&y=%2F');
  assert.strictEqual(seen.headers.host, 'ok.test');
  assert.strictEqual(r.url, 'http://ok.test/a/b?x=1&y=%2F'); assert.strictEqual(r.connected, '127.0.0.2');
  const port = await safeFetch('http://ok.test:8080/p', { policy: POL });
  assert.match(port.body.toString(), /^GET \/p via 127\.0\.0\.2:8080/);
  assert.strictEqual(SEEN[1].headers.host, 'ok.test:8080');
  assert.match((await safeFetch('http://127.0.0.2/literal', { policy: POL })).body.toString(), /via 127\.0\.0\.2:80/);
  assert.match((await safeFetch('http://[::ffff:127.0.0.2]/mapped', { policy: POL })).body.toString(), /via 127\.0\.0\.2/);
});

test('R1 methods and headers with CR/LF are refused', async () => {
  await refused('http://ok.test/', 'parse', POL, { method: 'GET /x HTTP/1.1\r\n' });
  await refused('http://ok.test/', 'parse', POL, { headers: { 'X-A': '1\r\nX-B: 2' } });
  assert.deepStrictEqual(SEEN, []);
});

// == R2, R3, R4 ==========================================================================================================
test('R2/R3 internal destinations are refused, and nothing is contacted', async () => {
  for (const url of ['http://127.0.0.1/', 'http://0.0.0.0/', 'http://[::]/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:7f00:1]/', 'http://[::127.0.0.1]/', 'http://[0:0:0:0:0:ffff:127.0.0.1]/', 'http://[64:ff9b::7f00:1]/',
    'http://[2002:7f00:1::]/', 'http://[2001:0:4136:e378:8000:63bf:80ff:fffe]/', 'http://[64:ff9b::7f00:2]/',
    'http://[::7f00:2]/', 'http://[2002:7f00:2::]/', 'http://internal.test/', 'http://mixed.test/', 'http://dual.test/',
    'http://mapped.test/', 'http://v6.test/', 'http://nat64.test/', 'http://metadata.test/', 'http://169.254.169.254/']) {
    await refused(url, 'address');
  }
  assert.deepStrictEqual(SEEN, []);
  await refused('http://nowhere.test/', 'resolve');
});

test('R2 an AAAA-only mapped name is classified and pinned as IPv4', async () => {
  const r = await safeFetch('http://mapped-ok.test/aaaa', { policy: POL });
  assert.strictEqual(r.connected, '127.0.0.2'); assert.strictEqual(hits('127.0.0.2')[0].headers.host, 'mapped-ok.test');
});

test('R4 DNS rebinding cannot change the connected address', async () => {
  const name = 'first.rebind.test';
  const r = await safeFetch(`http://${name}/pinned`, { policy: POL });
  assert.strictEqual(r.status, 200); assert.strictEqual(r.connected, '127.0.0.2');
  assert.strictEqual(QUERIES[`${name}/A`], 1);
  assert.deepStrictEqual(SEEN.map((s) => s.server), ['127.0.0.2']); assert.strictEqual(SEEN[0].headers.host, name);
  const again = await dns.promises.lookup(name, { family: 4 });
  assert.strictEqual(again.address, '127.0.0.1');            // a second lookup would have reached the internal address
  await refused(`http://${name}/second-time`, 'address');   // and the next use is checked again (R9)
  assert.deepStrictEqual(hits('127.0.0.1'), []);
  const hop = 'hop.rebind.test';
  const viaRedirect = await safeFetch(redirect(302, `http://${hop}/after`), { policy: POL });
  assert.strictEqual(viaRedirect.connected, '127.0.0.2'); assert.strictEqual(QUERIES[`${hop}/A`], 1);
  assert.deepStrictEqual(hits('127.0.0.1'), []);
});

test('checkUrl validates without fetching', async () => {
  const { parts, ip } = await checkUrl('http://ok.test:8080/save?x=1', { policy: POL });
  assert.deepStrictEqual([parts.scheme, parts.host, parts.port, parts.path, parts.query, ip],
    ['http', 'ok.test', 8080, '/save', 'x=1', '127.0.0.2']);
  assert.deepStrictEqual(SEEN, []);
  await assert.rejects(checkUrl('http://internal.test/', { policy: POL }), (e) => e.reason === 'address');
  await assert.rejects(checkUrl('file:///etc/passwd', { policy: POL }), (e) => e.reason === 'scheme');
});

// == R6 ==================================================================================================================
test('R6 every redirect hop is checked', async () => {
  const targets = [['http://127.0.0.1/', 'address'], ['http://internal.test/', 'address'], ['http://[::1]/', 'address'],
    ['http://[::ffff:127.0.0.1]/', 'address'], ['http://169.254.169.254/latest/meta-data/', 'address'],
    ['http://mapped.test/', 'address'], ['http://2130706433/', 'host'], ['http://0x7f.1/', 'host'],
    ['//2130706433/', 'host'], ['//internal.test/x', 'address'], ['file:///etc/passwd', 'scheme'],
    ['gopher://ok.test:80/_x', 'scheme'], ['dict://ok.test:80/x', 'scheme'], ['ftp://ok.test/', 'scheme'],
    ['http://ok.test:22/', 'port'], ['http://user@ok.test/', 'userinfo'], ['http://ok.test\\@127.0.0.1/', 'parse'],
    ['\\\\127.0.0.1\\x', 'parse']];
  for (const code of [301, 302, 303, 307, 308]) {
    for (const [target, reason] of targets) {
      SEEN.length = 0;
      await refused(redirect(code, target), reason);
      assert.deepStrictEqual(SEEN.map((s) => s.server), ['127.0.0.2'], `${code} ${target}`);
    }
  }
});

test('R6 relative, cross-host and counted redirects', async () => {
  let r = await safeFetch(redirect(302, '/final'), { policy: POL });
  assert.strictEqual(r.status, 200); assert.deepStrictEqual(r.redirects, ['http://ok.test/final']);
  r = await safeFetch(redirect(301, 'http://ok3.test/other'), { policy: POL });
  assert.strictEqual(r.connected, '127.0.0.3');
  r = await safeFetch('http://ok.test/hop/3', { policy: POL });
  assert.strictEqual(r.status, 200); assert.strictEqual(r.redirects.length, 3);
  SEEN.length = 0;
  await refused('http://ok.test/hop/4', 'redirect');
  assert.strictEqual(SEEN.length, 4);
  await refused('http://ok.test/hop/1', 'redirect', testPolicy({ max_redirects: 0 }));
  const manual = await safeFetch(redirect(302, 'http://127.0.0.1/'), { policy: POL, followRedirects: false });
  assert.strictEqual(manual.status, 302); assert.strictEqual(manual.headers.location, 'http://127.0.0.1/');
  assert.deepStrictEqual(hits('127.0.0.1'), []);
});

test('R6 method changes like a browser', async () => {
  for (const [code, method, expectMethod, keepsBody] of [[303, 'POST', 'GET', false], [303, 'PUT', 'GET', false],
    [302, 'POST', 'GET', false], [301, 'POST', 'GET', false], [307, 'POST', 'POST', true], [308, 'POST', 'POST', true],
    [302, 'PUT', 'PUT', true]]) {
    SEEN.length = 0;
    await safeFetch(redirect(code, '/landed'), { policy: POL, method, body: 'secret=1',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
    const last = SEEN[SEEN.length - 1];
    assert.strictEqual(last.path, '/landed'); assert.strictEqual(last.method, expectMethod, `${code} ${method}`);
    assert.strictEqual(last.body.toString() === 'secret=1', keepsBody, `${code} ${method} body`);
    assert.strictEqual('content-type' in last.headers, keepsBody, `${code} ${method} content-type`);
  }
});

const CREDENTIALS = { Authorization: 'Bearer abc', Cookie: 'session=xyz', 'X-Api-Key': 'k-123',
  'Proxy-Authorization': 'Basic eA==', Accept: 'application/json', 'User-Agent': 'NexaLink-test' };

test('R6 credentials and custom headers are dropped when the origin changes', async () => {
  await safeFetch(redirect(302, 'http://ok3.test/elsewhere'), { policy: POL, headers: CREDENTIALS });
  const [first, second] = SEEN;
  assert.strictEqual(first.headers.authorization, 'Bearer abc'); assert.strictEqual(first.headers['x-api-key'], 'k-123');
  assert.ok(!('proxy-authorization' in first.headers));
  for (const h of ['authorization', 'cookie', 'x-api-key', 'proxy-authorization']) assert.ok(!(h in second.headers), h);
  assert.strictEqual(second.headers.accept, 'application/json'); assert.strictEqual(second.headers['user-agent'], 'NexaLink-test');
  assert.strictEqual(second.headers.host, 'ok3.test');
  for (const target of ['http://ok.test:8080/port', 'http://127.0.0.2/same-ip']) {
    SEEN.length = 0;
    await safeFetch(redirect(307, target), { policy: POL, headers: CREDENTIALS });
    assert.ok(!('authorization' in SEEN[1].headers) && !('cookie' in SEEN[1].headers), target);
  }
  SEEN.length = 0;
  await safeFetch(redirect(302, '/same'), { policy: POL, headers: CREDENTIALS });
  assert.strictEqual(SEEN[1].headers.authorization, 'Bearer abc'); assert.strictEqual(SEEN[1].headers.cookie, 'session=xyz');
});

// == R7, R8 ==============================================================================================================
test('R7 the body is capped', async () => {
  assert.strictEqual((await safeFetch('http://ok.test/big/4096', { policy: POL })).body.length, 4096);
  await refused('http://ok.test/big/4097', 'limit');
  await refused('http://ok.test/stream/9000', 'limit');
  assert.strictEqual((await safeFetch('http://ok.test/stream/100', { policy: POL })).body.length, 100);
});

test('R7 content types per purpose', async () => {
  for (const [purpose, ctype, ok] of [['image', 'image/png', true], ['image', 'text/html', false],
    ['feed', 'application/rss+xml; charset=utf-8', true], ['feed', 'text/html', false], ['json', 'application/json', true],
    ['json', 'text/plain', false], ['csv', 'text/csv', true], ['calendar', 'text/calendar', true],
    ['html', 'application/json', false], ['generic', 'application/x-anything', true], ['document', 'font/woff2', true]]) {
    const url = `http://ok.test/ctype/${encodeURIComponent(ctype)}`;
    if (ok) assert.strictEqual((await safeFetch(url, { policy: POL, purpose })).body.toString(), 'typed');
    else await refused(url, 'type', POL, { purpose });
  }
});

test('R7 timeouts and connection failures', async () => {
  const started = Date.now();
  await refused('http://ok.test/slow/3', 'limit', testPolicy({ total_timeout_s: 1, connect_timeout_s: 1 }));
  assert.ok(Date.now() - started < 2500);
  await refused('http://127.0.0.4/', 'network');
  await refused('https://ok.test/', 'network');
});

test('statuses are returned as they are', async () => {
  const r = await safeFetch('http://ok.test/status/404', { policy: POL });
  assert.strictEqual(r.status, 404); assert.strictEqual(r.body.toString(), 'status page');
});

test('R8 unknown reasons become network and the message never changes', () => {
  const e = new FetchRefused('something-else', 'detail');
  assert.strictEqual(e.reason, 'network'); assert.strictEqual(e.message, USER_MESSAGE);
  assert.deepStrictEqual(sf.REASONS, ['scheme', 'parse', 'userinfo', 'host', 'resolve', 'address', 'port', 'redirect',
    'limit', 'type', 'network', 'status']);
});

test('fetches and refusals are recorded into ctx', async () => {
  const fetches = []; const ctx = { record: (f) => fetches.push(f) };
  await safeFetch('http://ok.test/recorded', { policy: POL, ctx });
  await assert.rejects(safeFetch('http://internal.test/', { policy: POL, ctx }));
  assert.strictEqual(fetches[0].client, 'safe_fetch'); assert.strictEqual(fetches[0].connected, '127.0.0.2');
  assert.strictEqual(fetches[1].refused, 'address'); assert.strictEqual(fetches[1].connected, null);
});

// == the vulnerable-code clients ===========================================================================================
test('httpGet reaches what it is given (every numeric form) and records the peer', async () => {
  const fetches = []; const ctx = { record: (f) => fetches.push(f) };
  for (const form of ['127.0.0.1', '2130706433', '0x7f.1', '0177.0.0.1', '127.1', 'internal.test']) {
    const r = await clients.httpGet(`http://${form}/get`, { ctx });
    assert.strictEqual(r.status, 200, form); assert.match(r.body.toString(), /^GET \/get via 127\.0\.0\.1:80/, form);
    assert.strictEqual(r.remoteAddress, '127.0.0.1', form);
  }
  assert.ok(fetches.every((f) => f.client === 'http.get' && f.connected === '127.0.0.1' && f.connected_port === 80));
  const capped = await clients.httpGet('http://127.0.0.2/big/10000', { maxBytes: 100 });
  assert.ok(capped.truncated && capped.body.length <= 100);
  const bad = await clients.httpGet('file:///etc/passwd', { ctx });
  assert.strictEqual(bad.status, 0); assert.ok(bad.error);
  const down = await clients.httpGet('http://127.0.0.4/', { ctx });
  assert.strictEqual(down.error, 'ECONNREFUSED');
  assert.strictEqual(fetches[fetches.length - 1].connected, null);
});

test('fetchFollow follows redirects anywhere and records the final URL', async () => {
  const fetches = []; const ctx = { record: (f) => fetches.push(f) };
  const r = await clients.fetchFollow(redirect(302, 'http://127.0.0.1/inside'), { ctx });
  assert.strictEqual(r.status, 200); assert.ok(r.redirected); assert.strictEqual(r.url, 'http://127.0.0.1/inside');
  assert.match(r.body.toString(), /via 127\.0\.0\.1:80/);
  assert.strictEqual(fetches[0].client, 'fetch'); assert.strictEqual(fetches[0].final_url, 'http://127.0.0.1/inside');
  assert.strictEqual(fetches[0].final_host, '127.0.0.1'); assert.strictEqual(fetches[0].status, 200);
  const posted = await clients.fetchFollow('http://127.0.0.2/post', { method: 'POST', body: 'k=v' });
  assert.match(posted.body.toString(), /body=k=v$/);
  const down = await clients.fetchFollow('http://127.0.0.4/', { ctx });
  assert.strictEqual(down.status, 0); assert.strictEqual(down.error, 'ECONNREFUSED');
});
