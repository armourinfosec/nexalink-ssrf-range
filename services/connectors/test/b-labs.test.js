// The connectors operations in src/ops/b-*.js (GQL-03, GQL-04, REST-VH-02, REST-INS-02, GQL-VH-03, SOAP-INS-04),
// in the connectors image with no network at all, a resolver of its own on 127.0.0.1:53 and listeners on
// 127.0.0.2–127.0.0.5 and 127.0.0.187 (tests/suites.d/connectors-b-labs.sh):
//
//   docker run --rm --network none --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 ... \
//     node --test --test-reporter=tap /opt/nexalink/test/b-labs.test.js
//
// The real destination policy is used: it allows ${INET_NET}.0/24 (203.0.113.0/24) only, so every loopback
// listener here is an internal destination that the patched code must refuse.
'use strict';
process.env.CORP_NET = '127.0.0';                         // the link archive host becomes 127.0.0.187
process.env.VALIDATOR_OBSERVER_URL = 'http://127.0.0.1:9';  // observations go nowhere (connection refused)
process.env.NODE_ENV = 'test';                              // no background poller unless a test starts one

const test = require('node:test');
const assert = require('node:assert');
const dgram = require('node:dgram');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');

const OPS = path.join(__dirname, '..', 'src', 'ops');
const { Worker, OpError } = require('worker.js');
const { USER_MESSAGE } = require('safe-fetch.js');
const gql03 = require(path.join(OPS, 'b-gql-03.js'));
const gql04 = require(path.join(OPS, 'b-gql-04.js'));
const restVh02 = require(path.join(OPS, 'b-rest-vh-02.js'));
const restIns02 = require(path.join(OPS, 'b-rest-ins-02.js'));
const gqlVh03 = require(path.join(OPS, 'b-gql-vh-03.js'));
const soapIns04 = require(path.join(OPS, 'b-soap-ins-04.js'));

function ctx() {
  const c = { fetches: [], output: () => {}, slot: () => '' };
  c.record = (f) => c.fetches.push(f);
  return c;
}

async function refusedWith(promise) {
  try {
    await promise;
  } catch (e) {
    assert.ok(e instanceof OpError, `expected an OpError, got ${e && e.stack}`);
    assert.strictEqual(e.kind, 'refused');
    assert.strictEqual(e.message, USER_MESSAGE);
    return e;
  }
  assert.fail('expected the operation to be refused');
  return null;
}

async function failsWith(promise, kind) {
  try {
    await promise;
  } catch (e) {
    assert.ok(e instanceof OpError, `expected an OpError, got ${e && e.stack}`);
    assert.strictEqual(e.kind, kind);
    return e;
  }
  assert.fail(`expected an OpError of kind ${kind}`);
  return null;
}

// -- an authoritative resolver on 127.0.0.1:53: each A query takes the next answer of the name's sequence ------------
const ZONE = {};
function zone(name, seq, ttl = 0) { ZONE[name] = { seq, ttl, count: 0 }; }

function dnsReply(msg) {
  let off = 12; const labels = [];
  while (off < msg.length && msg[off] !== 0) { labels.push(msg.toString('ascii', off + 1, off + 1 + msg[off])); off += msg[off] + 1; }
  const qtype = msg.readUInt16BE(off + 1);
  const question = msg.subarray(12, off + 5);
  const entry = ZONE[labels.join('.').toLowerCase()];
  let answers = [];
  if (entry && qtype === 1) {
    answers = entry.seq[Math.min(entry.count, entry.seq.length - 1)];
    entry.count += 1;
  }
  const head = Buffer.alloc(12);
  head.writeUInt16BE(msg.readUInt16BE(0), 0);
  head.writeUInt16BE(0x8400 | (msg.readUInt16BE(2) & 0x0100) | (entry ? 0 : 3), 2);
  head.writeUInt16BE(1, 4); head.writeUInt16BE(answers.length, 6);
  const rrs = answers.map((ip) => {
    const rr = Buffer.alloc(16);
    rr.writeUInt16BE(0xc00c, 0); rr.writeUInt16BE(1, 2); rr.writeUInt16BE(1, 4); rr.writeUInt32BE(entry.ttl, 6);
    rr.writeUInt16BE(4, 10); ip.split('.').forEach((o, i) => { rr[12 + i] = Number(o); });
    return rr;
  });
  return Buffer.concat([head, question, ...rrs]);
}

// -- listeners -------------------------------------------------------------------------------------------------------
const HITS = [];
const SECRET = 'console-signing-secret-x1';
const TARGET = 'http://app.nexalink.test/l/98q6qt';
const PENDING = '{"releases":[{"id":"rel-1","version":"4.18.0","approval_key":"k7m2q4za"}]}';

function site(req, res) {
  const where = `${req.socket.localAddress}:${req.socket.localPort}`;
  HITS.push({ where, method: req.method, url: req.url });
  const send = (status, body, type = 'text/html') => { res.writeHead(status, { 'Content-Type': type }); res.end(body); };
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    if (req.url === '/console') return send(200, `<h1>Console</h1><p>Signing secret: ${SECRET}</p>`);
    if (req.url === '/slow') return setTimeout(() => send(200, '<p>archive</p>'), 1000);
    if (req.url === '/mention') return send(200, `<p>Read <a href="${TARGET}">our list</a>.</p>`);
    if (req.url === '/api/releases/pending') return send(200, PENDING, 'application/json');
    if (req.url === '/status.json') {
      const internal = where.startsWith('127.0.0.3');
      return send(200, JSON.stringify({ page: { name: internal ? 'Internal components' : 'Partner status' },
        status: { indicator: 'none', description: 'All systems operational' },
        components: [{ name: 'API', status: 'operational' }], ...(internal ? { internal_ref: 'ref-internal-77' } : {}) }),
      'application/json');
    }
    if (req.method === 'POST' && req.url === '/api/releases/rel-1/unlock') {
      const key = (JSON.parse(body || '{}').key) || '';
      return key === 'k7m2q4za' ? send(200, '{"release":"rel-1","unlocked":true,"unlock_code":"unlock-55"}', 'application/json')
        : send(403, '{"error":"invalid approval key"}', 'application/json');
    }
    if (req.method === 'POST' && req.url === '/api/approvals') {
      const key = (JSON.parse(body || '{}').key) || '';
      return key === 'release-token-1' ? send(200, '{"release":"rel-1","approved":true,"approved_at":"2026-12-24T10:00:00Z"}', 'application/json')
        : send(403, '{"error":"invalid release token"}', 'application/json');
    }
    if (req.method === 'POST' && req.url === '/archive/v1/handshake') {
      return send(200, '{"archive":"nexalink-link-archive","version":"1.9.3","accepted":true}', 'application/json');
    }
    return send(200, `<p>${req.method} ${req.url}</p>`);
  });
}

const SERVERS = [];
let ARCHIVE_PORT = 0;
let CLOSED_PORT = 0;

test.before(async () => {
  const dns = dgram.createSocket('udp4');
  dns.on('message', (msg, rinfo) => dns.send(dnsReply(msg), rinfo.port, rinfo.address));
  await new Promise((r) => dns.bind(53, '127.0.0.1', r));
  SERVERS.push(dns);
  const listen = (server, port, host) => new Promise((r) => { server.listen(port, host, () => r(server.address().port)); SERVERS.push(server); });
  await listen(http.createServer(site), 8080, '127.0.0.2');
  await listen(http.createServer(site), 8080, '127.0.0.3');
  ARCHIVE_PORT = await listen(http.createServer(site), 0, '127.0.0.187');
  await listen(net.createServer(() => {}), 8080, '127.0.0.4');                                // accepts, never answers
  await listen(net.createServer((s) => s.end('-ERR unknown command\r\n')), 8080, '127.0.0.5'); // not HTTP
  const probe = net.createServer();
  CLOSED_PORT = await new Promise((r) => probe.listen(0, '127.0.0.2', () => r(probe.address().port)));
  await new Promise((r) => probe.close(r));
  zone('ci.nexalink.internal', [['127.0.0.3']], 600);
  zone('status.partner.test', [['203.0.113.30']], 5);
  zone('r1.203-0-113-10.127-0-0-2.rebind.oast.test', [['203.0.113.10'], ['127.0.0.2']]);
  zone('r2.203-0-113-10.127-0-0-2.rebind.oast.test', [['203.0.113.10'], ['127.0.0.2']]);
  zone('board.zone.oast.test', [['203.0.113.10'], ['127.0.0.2'], ['127.0.0.3']], 30);
  zone('board2.zone.oast.test', [['203.0.113.10'], ['127.0.0.2'], ['127.0.0.3']], 30);
});

test.after(() => { for (const s of SERVERS) s.close(); });

// -- GQL-03: testConnector ------------------------------------------------------------------------------------------
test('GQL-03 vulnerable: the connection test fetches any URL and shows the start of the answer', async () => {
  const out = await gql03.testConnectorVulnerable(ctx(), { url: 'http://127.0.0.2:8080/console' });
  assert.strictEqual(out.status, 200);
  assert.match(out.sample, new RegExp(SECRET));
  assert.ok(out.content_type.startsWith('text/html'));
});

test('GQL-03 secure: safe-fetch refuses the loopback console whichever path the URL took', async () => {
  const c = ctx();
  await refusedWith(gql03.testConnectorSecure(c, { url: 'http://127.0.0.2:8080/console' }));
  assert.ok(c.fetches.some((f) => f.refused === 'address'));
});

// -- GQL-04: reachable and createMonitor ------------------------------------------------------------------------------
test('GQL-04 vulnerable: one batch tells open ports from closed ones, unchecked', async () => {
  const urls = ['http://127.0.0.2:8080/', `http://127.0.0.2:${CLOSED_PORT}/`, 'http://127.0.0.187:' + ARCHIVE_PORT + '/'];
  const out = await gql04.reachableVulnerable(ctx(), { urls });
  assert.deepStrictEqual(out.results.map((r) => r.reachable), [true, false, true]);
  assert.deepStrictEqual(out.results.map((r) => r.url), urls);
});

test('GQL-04 vulnerable: a new monitor on an internal port reports up', async () => {
  const out = await gql04.createMonitorVulnerable(ctx(), { url: 'http://127.0.0.2:8080/', name: 'x' });
  assert.strictEqual(out.status, 'up');
  const down = await gql04.createMonitorVulnerable(ctx(), { url: `http://127.0.0.2:${CLOSED_PORT}/` });
  assert.deepStrictEqual([down.status, down.error_class], ['down', 'refused']);
});

test('GQL-04 secure: internal checks are refused and answer only "not reachable"', async () => {
  const e = await refusedWith(gql04.reachableSecure(ctx(), { urls: ['http://127.0.0.2:8080/', `http://127.0.0.2:${CLOSED_PORT}/`] }));
  assert.deepStrictEqual(e.detail.results.map((r) => r.reachable), [false, false]);
  await refusedWith(gql04.createMonitorSecure(ctx(), { url: 'http://127.0.0.2:8080/' }));
});

test('GQL-04: a batch has a size limit', async () => {
  await failsWith(gql04.reachableVulnerable(ctx(), { urls: [] }), 'invalid');
  await failsWith(gql04.reachableVulnerable(ctx(), { urls: Array(1001).fill('http://127.0.0.2:8080/') }), 'invalid');
});

// -- REST-VH-02: webmentions and the link archive --------------------------------------------------------------------
test('REST-VH-02 vulnerable: a source that links to the target is verified', async () => {
  const out = await restVh02.webmentionVulnerable(ctx(), { source: 'http://127.0.0.2:8080/mention', target: TARGET });
  assert.strictEqual(out.status, 'verified');
});

test('REST-VH-02 vulnerable: a slow internal service takes visibly longer than a closed port', async () => {
  let t = Date.now();
  assert.strictEqual((await restVh02.webmentionVulnerable(ctx(), { source: 'http://127.0.0.2:8080/slow', target: TARGET })).status, 'rejected');
  const slow = Date.now() - t;
  t = Date.now();
  assert.strictEqual((await restVh02.webmentionVulnerable(ctx(), { source: `http://127.0.0.2:${CLOSED_PORT}/`, target: TARGET })).status, 'rejected');
  const closed = Date.now() - t;
  assert.ok(slow >= 950 && closed < 300, `slow ${slow} ms, closed ${closed} ms`);
});

test('REST-VH-02 secure: internal sources are refused', async () => {
  await refusedWith(restVh02.webmentionSecure(ctx(), { source: 'http://127.0.0.2:8080/mention', target: TARGET }));
});

test('REST-VH-02: the archive handshake goes to the finance host on the given port', async () => {
  assert.deepStrictEqual(await restVh02.archiveConnect(ctx(), { port: ARCHIVE_PORT, workspace: 'larkspur' }),
    { connected: true, version: '1.9.3' });
  assert.ok(HITS.some((h) => h.where === `127.0.0.187:${ARCHIVE_PORT}` && h.url === '/archive/v1/handshake'));
  assert.deepStrictEqual(await restVh02.archiveConnect(ctx(), { port: CLOSED_PORT }), { connected: false });
  await failsWith(restVh02.archiveConnect(ctx(), { port: 70000 }), 'invalid');
});

// -- REST-INS-02: the quick check and release approvals --------------------------------------------------------------
test('REST-INS-02 vulnerable: a direct internal address fails the dns.lookup check', async () => {
  await failsWith(restIns02.quickCheckVulnerable(ctx(), { url: 'http://127.0.0.2:8080/api/releases/pending', keyword: 'x' }), 'denied');
  await failsWith(restIns02.quickCheckVulnerable(ctx(), { url: 'http://ci.nexalink.internal:8080/', keyword: 'x' }), 'denied');
  await failsWith(restIns02.quickCheckVulnerable(ctx(), { url: 'http://203.0.113.10:22/' }), 'denied');
});

test('REST-INS-02 vulnerable: a rebinding name passes the check and http.get reaches the internal host', async () => {
  const c = ctx();
  const out = await restIns02.quickCheckVulnerable(c, { url: 'http://r1.203-0-113-10.127-0-0-2.rebind.oast.test:8080/api/releases/pending',
    keyword: '"approval_key":"k7m' });
  assert.deepStrictEqual([out.status, out.keyword_found], ['up', true]);
  assert.strictEqual(c.fetches[0].connected, '127.0.0.2');
});

test('REST-INS-02 secure: the checked address is the one used, so the rebinding never happens', async () => {
  const before = HITS.length;
  await refusedWith(restIns02.quickCheckSecure(ctx(), { url: 'http://r2.203-0-113-10.127-0-0-2.rebind.oast.test:8080/api/releases/pending',
    keyword: '"approval_key":"k' }));
  await refusedWith(restIns02.quickCheckSecure(ctx(), { url: 'http://127.0.0.2:8080/api/releases/pending', keyword: 'x' }));
  assert.strictEqual(HITS.length, before);
});

test('REST-INS-02: an approval key unlocks the pending release and a release token approves it', async () => {
  assert.deepStrictEqual(await restIns02.releaseApprove(ctx(), { release: 'rel-1', key: 'k7m2q4za' }),
    { release: 'rel-1', unlocked: true, unlock_code: 'unlock-55' });
  assert.deepStrictEqual(await restIns02.releaseApprove(ctx(), { release: 'rel-1', key: 'release-token-1' }),
    { release: 'rel-1', approved: true, approved_at: '2026-12-24T10:00:00Z' });
  await failsWith(restIns02.releaseApprove(ctx(), { release: 'rel-1', key: 'wrong' }), 'rejected');
  await failsWith(restIns02.releaseApprove(ctx(), { release: '../x', key: 'k' }), 'invalid');
});

// -- GQL-VH-03: status-page widgets -----------------------------------------------------------------------------------
test('GQL-VH-03 vulnerable: names with a TTL under 30 s and internal addresses are refused at subscription', async () => {
  await failsWith(gqlVh03.subscribeVulnerable(ctx(), { url: 'http://status.partner.test:8080/status.json', workspace: 'w' }), 'invalid');
  await failsWith(gqlVh03.subscribeVulnerable(ctx(), { url: 'http://127.0.0.2:8080/status.json', workspace: 'w' }), 'denied');
});

test('GQL-VH-03 vulnerable: the address is checked once; every poll resolves the name again', async () => {
  gqlVh03.WIDGETS.clear();
  // answers: 203.0.113.10 (the TTL and address check), 127.0.0.2 (the first fetch), 127.0.0.3 (the next poll)
  const first = await gqlVh03.subscribeVulnerable(ctx(), { url: 'http://board.zone.oast.test:8080/status.json', workspace: 'w', name: 'Board' });
  assert.strictEqual(first.page, 'Partner status');
  const polled = await gqlVh03.pollVulnerable(ctx(), { id: first.id });
  assert.strictEqual(polled.page, 'Internal components');
  assert.match(polled.payload, /ref-internal-77/);
  const listed = await gqlVh03.widgets(ctx(), { workspace: 'w' });
  assert.deepStrictEqual(listed.widgets.map((w) => [w.id, w.polls]), [[first.id, 2]]);
});

test('GQL-VH-03 secure: subscription and every poll go through safe-fetch', async () => {
  gqlVh03.WIDGETS.clear();
  await refusedWith(gqlVh03.subscribeSecure(ctx(), { url: 'http://127.0.0.2:8080/status.json', workspace: 'w' }));
  const w = await gqlVh03.subscribeVulnerable(ctx(), { url: 'http://board2.zone.oast.test:8080/status.json', workspace: 'w' });
  await refusedWith(gqlVh03.pollSecure(ctx(), { id: w.id }));
  const [after] = (await gqlVh03.widgets(ctx(), { workspace: 'w' })).widgets;
  assert.deepStrictEqual([after.error, after.page], [USER_MESSAGE, 'Partner status']);
});

test('GQL-VH-03: the poller refreshes due widgets as scheduled jobs and a reset clears them', async () => {
  gqlVh03.WIDGETS.clear();
  const worker = new Worker('connectors', 'node', {});
  gqlVh03.register(worker);
  worker.modes[gqlVh03.LAB] = 'vulnerable';
  const runs = [];
  const run = worker.run.bind(worker);
  worker.run = (op, params, actor, trigger) => { runs.push([op, trigger]); return run(op, params, actor, trigger); };
  zone('poll.zone.oast.test', [['203.0.113.10'], ['127.0.0.2']], 30);
  const w = await gqlVh03.subscribeVulnerable(ctx(), { url: 'http://poll.zone.oast.test:8080/status.json', workspace: 'w' });
  gqlVh03.WIDGETS.get(w.id).nextAt = Date.now();
  const timer = gqlVh03.startPoller(worker);
  await new Promise((r) => setTimeout(r, 2500));
  clearInterval(timer);
  assert.deepStrictEqual(runs[0], ['gql.status_page_poll', 'scheduled']);
  assert.strictEqual(gqlVh03.WIDGETS.get(w.id).polls, 2);
  for (const h of worker.resetHooks) await h(gqlVh03.LAB);
  assert.strictEqual(gqlVh03.WIDGETS.size, 0);
});

// -- SOAP-INS-04: LookupEndpoint --------------------------------------------------------------------------------------
test('SOAP-INS-04 vulnerable: the fault class tells absent hosts, closed ports and odd services apart', async () => {
  const endpoints = ['http://127.0.0.2:8080/', `http://127.0.0.2:${CLOSED_PORT}/`, 'http://127.0.0.4:8080/',
    'http://127.0.0.5:8080/', 'http://10.255.255.1/'];
  const out = await soapIns04.lookupVulnerable(ctx(), { endpoints });
  assert.deepStrictEqual(out.results.map((r) => r.status),
    ['OK', 'Client.ConnectionRefused', 'Server.Timeout', 'Server.InvalidResponse', 'Client.Unreachable']);
});

test('SOAP-INS-04 secure: every internal endpoint is refused with one answer', async () => {
  const e = await refusedWith(soapIns04.lookupSecure(ctx(), { endpoints: ['http://127.0.0.2:8080/', `http://127.0.0.2:${CLOSED_PORT}/`] }));
  assert.deepStrictEqual(e.detail.results.map((r) => r.status), ['Failed', 'Failed']);
  await failsWith(soapIns04.lookupVulnerable(ctx(), { endpoints: Array(33).fill('http://127.0.0.2:8080/') }), 'invalid');
});

test('every b-* operation is registered with its lab', () => {
  const worker = new Worker('connectors', 'node', {});
  for (const mod of [gql03, gql04, restVh02, restIns02, soapIns04]) mod.register(worker);
  gqlVh03.register(worker);
  const ops = Object.fromEntries(Object.entries(worker.ops).map(([k, v]) => [k, v.lab]));
  assert.deepStrictEqual(ops, {
    'gql.test_connector': 'gql-03-scalar-literal', 'gql.reachable': 'gql-04-alias-scan', 'gql.create_monitor': 'gql-04-alias-scan',
    'api.webmentions': 'rest-vh-02-webmention-timing', 'archive.connect': null,
    'api.monitors.check_verbose': 'rest-ins-02-monitor-release', 'api.ci.release_approve': 'rest-ins-02-monitor-release',
    'soap.directory.lookup': 'soap-ins-04-legacy-directory', 'gql.status_page_subscribe': 'gql-vh-03-status-page-ttl',
    'gql.status_page_poll': 'gql-vh-03-status-page-ttl', 'gql.status_page_widgets': null,
  });
});
