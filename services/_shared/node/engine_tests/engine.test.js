// Engine behaviour the connectors labs rely on, re-checked in the pinned Node image (PLAN §2.9, §8). Run with no
// network (loopback only): node --test --test-reporter=tap /opt/nexalink/lib/engine_tests/
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const url = require('node:url');

let port;
const seen = [];
const server = http.createServer((req, res) => {
  seen.push({ method: req.method, path: req.url, host: req.headers.host, remote: req.socket.localAddress });
  if (req.url.startsWith('/redirect?to=')) {
    res.writeHead(302, { Location: decodeURIComponent(req.url.slice('/redirect?to='.length)) });
    return res.end();
  }
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end(`${req.method} ${req.url} via ${req.socket.localAddress}`);
});

test.before(() => new Promise((resolve) => server.listen(0, '127.0.0.1', () => { port = server.address().port; resolve(); })));
test.after(() => server.close());

function get(target) {
  return new Promise((resolve, reject) => {
    const req = http.get(target, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.setTimeout(3000, () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

const FORMS = ['2130706433', '0x7f.1', '0177.0.0.1', '127.1', '%31%32%37.0.0.1'];

test('WHATWG URL canonicalises every numeric and percent-encoded form to the dotted quad', () => {
  for (const form of FORMS) {
    assert.strictEqual(new URL(`http://${form}:8080/`).hostname, '127.0.0.1', form);
  }
  assert.strictEqual(new URL('http://2852039166/').hostname, '169.254.169.254');
  assert.strictEqual(new URL('http://0xa9fea9fe/').hostname, '169.254.169.254');
  assert.strictEqual(new URL('http://0251.0376.0251.0376/').hostname, '169.254.169.254');
  assert.strictEqual(new URL('http://169.254.43518/').hostname, '169.254.169.254');
});

test('legacy url.parse keeps the raw string (and loses the percent-encoded host)', () => {
  for (const form of ['2130706433', '0x7f.1', '0177.0.0.1', '127.1']) {
    assert.strictEqual(url.parse(`http://${form}:8080/`).hostname, form.toLowerCase(), form);
  }
  assert.notStrictEqual(url.parse('http://%31%32%37.0.0.1:8080/').hostname, '127.0.0.1');
  assert.doesNotMatch(url.parse('http://2852039166/').hostname, /^\d{1,3}(\.\d{1,3}){3}$/);
});

test('http.get connects to loopback for every form', async () => {
  for (const form of FORMS) {
    const r = await get(`http://${form}:${port}/numeric`);
    assert.match(r.body, /^GET \/numeric via 127\.0\.0\.1/, form);
  }
});

test('http.get with userinfo connects to the host after the @', async () => {
  const r = await get(`http://allowed.example@127.0.0.1:${port}/ui`);
  assert.match(r.body, /via 127\.0\.0\.1/);
});

test('fetch refuses URLs with credentials', async () => {
  await assert.rejects(fetch(`http://allowed.example@127.0.0.1:${port}/`));
});

test('fetch follows redirects by default and not with redirect: manual', async () => {
  const target = encodeURIComponent(`http://127.0.0.1:${port}/landed`);
  const followed = await fetch(`http://127.0.0.1:${port}/redirect?to=${target}`);
  assert.strictEqual(await followed.text(), `GET /landed via 127.0.0.1`);
  const manual = await fetch(`http://127.0.0.1:${port}/redirect?to=${target}`, { redirect: 'manual' });
  assert.strictEqual(manual.status, 302);
});

test('node runtime version is pinned', () => {
  assert.strictEqual(process.versions.node, '24.24.0');
});
