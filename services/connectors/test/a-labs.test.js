// connectors labs bas-02, bas-03, flt-02, red-02, bld-01, rest-07, soap-03 and soap-07 (and the service console), in
// the connectors image with no network at all (./nexalink test, suite "Connectors labs: …"):
//
//   docker run --rm --network none --sysctl net.ipv4.ip_unprivileged_port_start=0 ... \
//     node --test --test-reporter=tap /opt/nexalink/test/a-labs.test.js
//
// Listeners: 127.0.0.2 is "the internet" (allowed by the test policy, 127.0.0.0/24 except 127.0.0.1), 127.0.1.1 is
// "the company network" (outside the policy: the Ops Console, the config service and the CI server), 127.0.0.3 is a
// second public site. Names are answered by a stub of dns.lookup / dns.promises.lookup, so a name can change its
// answer between two lookups the way a rebinding name does.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const dns = require('node:dns');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

// -- the test policy (before safe-fetch.js is loaded) ---------------------------------------------------------------
const REAL_POLICY = ['/opt/nexalink/policy.json', path.join(__dirname, '..', '..', '_shared', 'policy.json')]
  .find((p) => fs.existsSync(p));
const POLICY = path.join(os.tmpdir(), `connectors-a-policy-${process.pid}.json`);
fs.writeFileSync(POLICY, JSON.stringify({ ...JSON.parse(fs.readFileSync(REAL_POLICY, 'utf8')),
  allow_networks: ['127.0.0.0/24'], deny_addresses: ['127.0.0.1'], connect_timeout_s: 2, total_timeout_s: 5 }));
process.env.NEXALINK_POLICY = POLICY;

// -- names ------------------------------------------------------------------------------------------------------------
const NAMES = new Map();   // name -> list of answers; each lookup takes the next one, the last one repeats
function answerFor(name) {
  const list = NAMES.get(String(name).toLowerCase());
  if (!list) return null;
  return list.length > 1 ? list.shift() : list[0];
}
const realLookup = dns.lookup;
dns.lookup = function lookup(hostname, options, callback) {
  const cb = typeof options === 'function' ? options : callback;
  const opts = typeof options === 'object' && options ? options : {};
  const a = answerFor(hostname);
  if (a === null) return realLookup.call(dns, hostname, options, callback);
  if (opts.all) return process.nextTick(cb, null, [{ address: a, family: 4 }]);
  return process.nextTick(cb, null, a, 4);
};
const realPromiseLookup = dns.promises.lookup;
dns.promises.lookup = async function lookup(hostname, options = {}) {
  const a = answerFor(hostname);
  if (a === null) return realPromiseLookup.call(dns.promises, hostname, options);
  return options && options.all ? [{ address: a, family: 4 }] : { address: a, family: 4 };
};

const SRC = path.join(__dirname, '..', 'src');
const consoleServer = require(path.join(SRC, 'console.js'));
const common = require(path.join(SRC, 'ops', 'a-common.js'));
const conn = require(path.join(SRC, 'ops', 'a-connectors.js'));
const mon = require(path.join(SRC, 'ops', 'a-monitors.js'));
const soap = require(path.join(SRC, 'ops', 'a-soap.js'));

// -- listeners -------------------------------------------------------------------------------------------------------
const HITS = [];
const SECRET = 'cfgsecretvaluexyz234';
const DEPLOY = 'abcd2345';
function send(res, status, body, type = 'text/plain', extra = {}) {
  const buf = Buffer.from(body);
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': buf.length, ...extra });
  res.end(buf);
}
function publicSite(req, res) {
  HITS.push({ where: 'public', path: req.url });
  if (req.url === '/schema.json') {
    return send(res, 200, JSON.stringify({ title: 'Contact', type: 'object', required: ['email'],
      properties: { email: { type: 'string', format: 'email' }, name: { type: 'string' }, score: { type: 'integer' } } }),
    'application/json');
  }
  if (req.url === '/sample') return send(res, 200, JSON.stringify({ service: 'AcmeCRM webhooks', accepts: 'POST' }), 'application/json');
  if (req.url === '/page') return send(res, 200, '<h1>All Systems Operational</h1>', 'text/html');
  if (req.url === '/issuer/.well-known/openid-configuration') {
    return send(res, 200, JSON.stringify({ issuer: 'http://127.0.0.2/issuer', authorization_endpoint: 'http://127.0.0.2/authorize',
      token_endpoint: 'http://127.0.0.2/token', scopes_supported: ['openid'] }), 'application/json');
  }
  if (req.url === '/redir/.well-known/openid-configuration') {
    return send(res, 302, '', 'text/plain', { Location: 'http://127.0.1.1/oauth-clients' });
  }
  return send(res, 404, 'not found');
}
function companySite(req, res) {
  HITS.push({ where: 'company', path: req.url });
  if (req.url.startsWith('/workspaces/larkspur-sandbox/upgrade')) return send(res, 200, '<p>Larkspur Sandbox is now on the Enterprise plan</p>', 'text/html');
  if (req.url === '/oauth-clients') return send(res, 200, JSON.stringify({ clients: [{ client_id: 'nexalink-web', client_secret: SECRET }] }), 'application/json');
  if (req.url === '/api/settings') return send(res, 200, JSON.stringify({ server: 'ci', deploy_token: DEPLOY }), 'application/json');
  if (req.url === '/latest/meta-data/tags/instance/DeployKey') return send(res, 200, SECRET);
  return send(res, 200, `company page ${req.url}`);
}
const CI_CALLS = [];
function ciServer(req, res) {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = JSON.parse(Buffer.concat(chunks).toString() || '{}');
    CI_CALLS.push({ path: req.url, body });
    if (req.url === '/api/integrations/connect') {
      return body.token === DEPLOY ? send(res, 200, JSON.stringify({ connected: true, integration: 'deploy' }), 'application/json')
        : send(res, 401, JSON.stringify({ error: 'invalid token' }), 'application/json');
    }
    return send(res, 404, '{}', 'application/json');
  });
}
const servers = [];
function listen(handler, host, port) {
  return new Promise((resolve, reject) => {
    const s = http.createServer(handler);
    s.once('error', reject);
    s.listen(port, host, () => { servers.push(s); resolve(s); });
  });
}

test.before(async () => {
  await listen(publicSite, '127.0.0.2', 80);
  await listen((req, res) => send(res, 200, 'second public site'), '127.0.0.3', 80);
  await listen(companySite, '127.0.1.1', 80);
  await listen(ciServer, '127.0.1.1', 8080);
  NAMES.set('ci.nexalink.internal', ['127.0.1.1']);
  NAMES.set('admin.nexalink.internal', ['127.0.1.1']);
  NAMES.set('status.partner.test', ['127.0.0.2']);
});
test.after(() => { for (const s of servers) s.close(); fs.rmSync(POLICY, { force: true }); });

function ctx(secure = false) {
  const fetches = [];
  return { secure, fetches, record: (f) => fetches.push(f), slot: () => '', output: () => {} };
}
async function refusedAs(promise, kind = 'refused') {
  await assert.rejects(promise, (e) => {
    assert.strictEqual(e.kind, kind, `expected kind ${kind}, got ${e.kind}: ${e.message}`);
    if (kind === 'refused') assert.strictEqual(e.message, "We couldn't fetch that URL.");
    return true;
  });
}
const visible = (r) => JSON.parse(JSON.stringify(r, (k, v) => (k === 'response_ms' ? undefined : v)));

// -- console -----------------------------------------------------------------------------------------------------------
test('the service console shows the connector signing secret on / and /config', async () => {
  const worker = { ops: { a: 1 }, started: Date.now(), slots: { [consoleServer.SECRET_SLOT]: 'consolesecret2345abcd' } };
  const s = await listen(consoleServer.handler(worker), '127.0.0.1', 0);
  const port = s.address().port;
  const get = (p) => new Promise((resolve) => http.get(`http://127.0.0.1:${port}${p}`, (res) => {
    let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => resolve({ status: res.statusCode, body: b, type: res.headers['content-type'] }));
  }));
  const page = await get('/');
  assert.strictEqual(page.status, 200);
  assert.match(page.body, /consolesecret2345abcd/);
  const cfg = await get('/config');
  assert.strictEqual(JSON.parse(cfg.body).signing.signing_secret, 'consolesecret2345abcd');
  assert.strictEqual(consoleServer.PORT, 8005);
});

// -- bas-02 ------------------------------------------------------------------------------------------------------------
test('bas-02 vulnerable: schema import fetches an internal GET action and shows the answer as an invalid schema', async () => {
  const c = ctx();
  const r = await conn.schemaImportVulnerable(c, { schema_url: 'http://127.0.1.1/workspaces/larkspur-sandbox/upgrade?plan=enterprise' });
  assert.strictEqual(r.imported, false);
  assert.match(r.excerpt, /Enterprise plan/);
  assert.ok(HITS.some((h) => h.where === 'company' && h.path.includes('upgrade?plan=enterprise')));
  assert.strictEqual(c.fetches[0].client, 'fetch');
});

test('bas-02 secure: the internal address is refused before any request', async () => {
  const before = HITS.filter((h) => h.where === 'company').length;
  await refusedAs(conn.schemaImportSecure(ctx(true), { schema_url: 'http://127.0.1.1/workspaces/larkspur-sandbox/upgrade?plan=enterprise' }));
  assert.strictEqual(HITS.filter((h) => h.where === 'company').length, before);
});

test('bas-02 benign: a JSON Schema and a sample record import the same way in both builds', async () => {
  for (const url of ['http://127.0.0.2/schema.json', 'http://127.0.0.2/sample']) {
    const a = await conn.schemaImportVulnerable(ctx(), { schema_url: url });
    const b = await conn.schemaImportSecure(ctx(true), { schema_url: url });
    assert.deepStrictEqual(a, b);
    assert.strictEqual(a.imported, true);
  }
  const s = await conn.schemaImportSecure(ctx(true), { schema_url: 'http://127.0.0.2/schema.json' });
  assert.deepStrictEqual(s.fields.map((f) => [f.name, f.required]), [['email', true], ['name', false], ['score', false]]);
  assert.strictEqual(conn.readSchema(Buffer.from('<html>')), null);
});

// -- flt-02 ------------------------------------------------------------------------------------------------------------
test('flt-02 quirk: url.parse calls the numeric forms names, WHATWG URL makes them the metadata address', () => {
  for (const form of ['2852039166', '0xa9fea9fe', '0251.0376.0251.0376', '169.254.43518', '0xa9.0xfe.0xa9.0xfe']) {
    const url = `http://${form}/latest/user-data`;
    assert.strictEqual(conn.legacyHostCheck(url), null, form);
    assert.strictEqual(new URL(url).hostname, '169.254.169.254', form);
  }
  for (const blocked of ['http://169.254.169.254/', 'http://127.0.0.1/', 'http://10.1.2.3/', 'http://172.31.93.40/',
    'http://admin.nexalink.internal/', 'http://localhost/', 'http://ci/']) {
    assert.ok(conn.legacyHostCheck(blocked), blocked);
  }
  assert.strictEqual(conn.legacyHostCheck('http://hooks.acmecrm.example/'), null);
});

test('flt-02 vulnerable: an integer address passes the check and http.get connects to the address it stands for', async () => {
  const c = ctx();
  const r = await conn.connectionTestVulnerable(c, { base_url: 'http://2130706689/latest/meta-data/tags/instance/DeployKey' });
  assert.strictEqual(r.http_status, 200);
  assert.strictEqual(r.preview, SECRET);
  assert.strictEqual(c.fetches[0].connected, '127.0.1.1');
  await refusedAs(conn.connectionTestVulnerable(ctx(), { base_url: 'http://127.0.1.1/' }), 'not_allowed');
});

test('flt-02 secure: every numeric form is refused; benign tests look the same in both builds', async () => {
  for (const form of ['2130706689', '0x7f000101', '0177.0.1.1', '127.0.257', '127.0.1.1']) {
    await refusedAs(conn.connectionTestSecure(ctx(true), { base_url: `http://${form}/` }));
  }
  const a = await conn.connectionTestVulnerable(ctx(), { base_url: 'http://status.partner.test/sample' });
  const b = await conn.connectionTestSecure(ctx(true), { base_url: 'http://status.partner.test/sample' });
  assert.deepStrictEqual(visible(a), visible(b));
});

// -- red-02 ------------------------------------------------------------------------------------------------------------
test('red-02 vulnerable: the first hop is checked, the redirect is followed unchecked', async () => {
  await refusedAs(conn.discoverVulnerable(ctx(), { issuer_url: 'http://127.0.1.1' }));
  const c = ctx();
  const r = await conn.discoverVulnerable(c, { issuer_url: 'http://127.0.0.2/redir' });
  assert.strictEqual(r.valid, false);
  assert.match(r.excerpt, new RegExp(SECRET));
  assert.match(c.fetches[0].final_url, /127\.0\.1\.1\/oauth-clients/);
});

test('red-02 secure: every hop is checked, so the redirect to the company network is refused', async () => {
  await refusedAs(conn.discoverSecure(ctx(true), { issuer_url: 'http://127.0.0.2/redir' }));
  const a = await conn.discoverVulnerable(ctx(), { issuer_url: 'http://127.0.0.2/issuer/' });
  const b = await conn.discoverSecure(ctx(true), { issuer_url: 'http://127.0.0.2/issuer/' });
  assert.deepStrictEqual(a, b);
  assert.strictEqual(a.valid, true);
  assert.strictEqual(a.provider.token_endpoint, 'http://127.0.0.2/token');
});

// -- bas-03 ------------------------------------------------------------------------------------------------------------
test('bas-03 vulnerable: bulk check reports up, refused and the address, which maps hosts and ports', async () => {
  const r = await mon.bulkCheckVulnerable(ctx(), { urls: 'http://127.0.0.2/page\nhttp://127.0.1.1:8999/\nhttp://admin.nexalink.internal/' });
  assert.strictEqual(r.checked, 3);
  assert.strictEqual(r.results[0].status, 'up');
  assert.deepStrictEqual([r.results[1].status, r.results[1].error_class, r.results[1].address], ['down', 'refused', '127.0.1.1']);
  assert.deepStrictEqual([r.results[2].status, r.results[2].address], ['up', '127.0.1.1']);
  const created = await mon.createMonitorVulnerable(ctx(), { url: 'http://127.0.1.1/' });
  assert.strictEqual(created.status, 'up');
  assert.throws(() => mon.urlList(Array.from({ length: 51 }, (_, i) => `http://h${i}.test/`)), /at most 50/);
});

test('bas-03 secure: internal addresses are refused, every failure is the same Down, no monitor on them', async () => {
  await assert.rejects(mon.bulkCheckSecure(ctx(true), { urls: ['http://127.0.0.2/page', 'http://127.0.1.1:8999/'] }), (e) => {
    assert.strictEqual(e.kind, 'refused');
    assert.deepStrictEqual(e.detail.results.map((x) => [x.status, x.error_class, x.address]), [['up', '', '127.0.0.2'], ['down', '', '']]);
    return true;
  });
  await refusedAs(mon.createMonitorSecure(ctx(true), { url: 'http://127.0.1.1/' }));
  const a = await mon.bulkCheckVulnerable(ctx(), { urls: ['http://127.0.0.2/page', 'http://127.0.0.3/'] });
  const b = await mon.bulkCheckSecure(ctx(true), { urls: ['http://127.0.0.2/page', 'http://127.0.0.3/'] });
  assert.deepStrictEqual(visible(a), visible(b));
});

// -- bld-01 ------------------------------------------------------------------------------------------------------------
test('bld-01 vulnerable: the keyword answer is a yes/no oracle over an internal response', async () => {
  const yes = await mon.keywordCheckVulnerable(ctx(), { url: 'http://ci.nexalink.internal/api/settings', keyword: '"deploy_token":"abc' });
  const no = await mon.keywordCheckVulnerable(ctx(), { url: 'http://ci.nexalink.internal/api/settings', keyword: '"deploy_token":"abd' });
  assert.deepStrictEqual([yes.found, no.found], [true, false]);
});

test('bld-01 secure: the CI server is refused, and it reads like a missing keyword', async () => {
  await refusedAs(mon.keywordCheckSecure(ctx(true), { url: 'http://ci.nexalink.internal/api/settings', keyword: '"deploy_token":"a' }));
  for (const keyword of ['Operational', 'Degraded']) {
    const a = await mon.keywordCheckVulnerable(ctx(), { url: 'http://status.partner.test/page', keyword });
    const b = await mon.keywordCheckSecure(ctx(true), { url: 'http://status.partner.test/page', keyword });
    assert.deepStrictEqual(a, b);
  }
});

test('bld-01 business action: ci.connect posts the token to the CI server and reports only connected or not', async () => {
  assert.deepStrictEqual(await mon.ciConnect(ctx(), { token: 'wrongtok' }), { connected: false });
  const ok = await mon.ciConnect(ctx(), { token: DEPLOY });
  assert.strictEqual(ok.connected, true);
  assert.deepStrictEqual(CI_CALLS.at(-1), { path: '/api/integrations/connect', body: { token: DEPLOY } });
});

// -- rest-07 -----------------------------------------------------------------------------------------------------------
test('rest-07 vulnerable: up/down with a keyword is an oracle; secure refuses; benign equal', async () => {
  const yes = await mon.apiCheckVulnerable(ctx(), { url: 'http://ci.nexalink.internal/api/settings', keyword: '"deploy_token":"ab' });
  const no = await mon.apiCheckVulnerable(ctx(), { url: 'http://ci.nexalink.internal/api/settings', keyword: '"deploy_token":"zz' });
  assert.deepStrictEqual([yes.status, no.status], ['up', 'down']);
  await refusedAs(mon.apiCheckSecure(ctx(true), { url: 'http://ci.nexalink.internal/api/settings', keyword: '"' }));
  const a = await mon.apiCheckVulnerable(ctx(), { url: 'http://127.0.0.2/page', keyword: 'Operational' });
  const b = await mon.apiCheckSecure(ctx(true), { url: 'http://127.0.0.2/page', keyword: 'Operational' });
  assert.deepStrictEqual(visible(a), visible(b));
});

// -- soap-03 -----------------------------------------------------------------------------------------------------------
test('soap-03: the old ProbeEndpoint reads an internal answer; secure and CheckEndpoint refuse it', async () => {
  const r = await soap.probeVulnerable(ctx(), { endpoint: 'http://127.0.1.1/latest/meta-data/tags/instance/DeployKey' });
  assert.strictEqual(r.body, SECRET);
  await refusedAs(soap.probeSecure(ctx(true), { endpoint: 'http://127.0.1.1/latest/meta-data/tags/instance/DeployKey' }));
  await refusedAs(soap.checkEndpoint(ctx(true), { endpoint: 'http://127.0.1.1/' }));
  const a = await soap.probeVulnerable(ctx(), { endpoint: 'http://127.0.0.2/sample' });
  const b = await soap.probeSecure(ctx(true), { endpoint: 'http://127.0.0.2/sample' });
  assert.deepStrictEqual(visible(a), visible(b));
});

// -- soap-07 -----------------------------------------------------------------------------------------------------------
test('soap-07 vulnerable: the 1.2 path checks one lookup and connects with another (rebinding)', async () => {
  await refusedAs(soap.check12Vulnerable(ctx(), { target: 'http://127.0.1.1/' }), 'not_allowed');
  NAMES.set('t1.rebind.test', ['203.0.113.10', '127.0.1.1']);
  const c = ctx();
  const r = await soap.check12Vulnerable(c, { target: 'http://t1.rebind.test/latest/meta-data/tags/instance/DeployKey' });
  assert.strictEqual(r.snippet, SECRET);
  assert.strictEqual(c.fetches[0].connected, '127.0.1.1');
});

test('soap-07 secure: one lookup, checked and pinned, so the second answer never matters', async () => {
  NAMES.set('t2.rebind.test', ['127.0.0.3', '127.0.1.1']);
  const r = await soap.check12Secure(ctx(true), { target: 'http://t2.rebind.test/latest/meta-data/tags/instance/DeployKey' });
  assert.strictEqual(r.snippet, 'second public site');          // the checked address, not the company network
  await refusedAs(soap.check12Secure(ctx(true), { target: 'http://t2.rebind.test/' }));   // now it answers 127.0.1.1
  NAMES.set('t3.rebind.test', ['203.0.113.10', '127.0.1.1']);
  await refusedAs(soap.checkTarget(ctx(true), { target: 'http://t3.rebind.test/' }));
  // A public site: in this sandbox its address is on loopback, so the vulnerable check is shown a public answer first.
  NAMES.set('www.partner.test', ['203.0.113.20', '127.0.0.2']);
  const a = await soap.check12Vulnerable(ctx(), { target: 'http://www.partner.test/page', keyword: 'Operational' });
  NAMES.set('www.partner.test', ['127.0.0.2']);
  const b = await soap.check12Secure(ctx(true), { target: 'http://www.partner.test/page', keyword: 'Operational' });
  assert.deepStrictEqual(visible(a), visible(b));
  assert.ok(soap.privateAddress('169.254.169.254') && soap.privateAddress('::ffff:10.0.0.1') && !soap.privateAddress('203.0.113.10'));
});

test('error classes name what a monitor saw', () => {
  assert.deepStrictEqual(['ECONNREFUSED', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENOTFOUND', 'ECONNRESET', 'ERR_INVALID_URL', 'X'].map(common.errorClass),
    ['refused', 'timed_out', 'unreachable', 'unknown_host', 'invalid_response', 'invalid_url', 'error']);
});
