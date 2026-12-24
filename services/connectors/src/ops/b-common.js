'use strict';
// Helpers shared by the connectors features in b-*.js (GraphQL connection tests and reachability, status-page
// widgets, webmentions, the link archive, quick monitor checks, release approvals and the legacy directory).
// This file registers no operation.
const http = require('node:http');
const { OpError } = require('worker.js');
const { FetchRefused, USER_MESSAGE, loadPolicy } = require('safe-fetch.js');

const SAMPLE_CHARS = 2048;

function policy() {
  return loadPolicy();
}

// Secure code: every refusal of safe-fetch.js ends the job with the one user message and kind "refused".
function refused(e, detail = {}) {
  if (e instanceof FetchRefused) return new OpError(USER_MESSAGE, 'refused', 422, detail);
  return e;
}

function sample(body, chars = SAMPLE_CHARS) {
  return Buffer.isBuffer(body) ? body.toString('utf8').slice(0, chars) : String(body || '').slice(0, chars);
}

// Run fn over items with at most `limit` running at once; results keep the input order.
async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  async function lane() {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, lane));
  return out;
}

// A JSON POST to a fixed internal service (business actions: the link archive and the CI server). The address is
// NexaLink's own configuration, never a URL from a request.
function postJson(host, port, path, payload, ctx, timeout = 5000) {
  const body = Buffer.from(JSON.stringify(payload));
  return new Promise((resolve) => {
    const result = { status: 0, body: Buffer.alloc(0), error: '' };
    let finished = false;
    const done = () => {
      if (finished) return;
      finished = true;
      if (ctx && typeof ctx.record === 'function') {
        ctx.record({ client: 'http.request', url: `http://${host}:${port}${path}`, host, port, connected: result.status ? host : null,
          status: result.status || null, error: result.error || null });
      }
      resolve(result);
    };
    const req = http.request({ host, port, path, method: 'POST', agent: false, headers: {
      'Content-Type': 'application/json', 'Content-Length': body.length, 'User-Agent': 'NexaLink/2.14' } }, (res) => {
      result.status = res.statusCode;
      const chunks = [];
      res.on('data', (c) => { if (chunks.length < 64) chunks.push(c); });
      res.on('end', () => { result.body = Buffer.concat(chunks); done(); });
      res.on('error', done);
    });
    req.setTimeout(timeout, () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', (e) => { result.error = e.code || e.message; done(); });
    req.end(body);
  });
}

function parseJson(buf) {
  try { return JSON.parse(Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf)); } catch (_) { return null; }
}

module.exports = { OpError, USER_MESSAGE, FetchRefused, policy, refused, sample, pool, postJson, parseJson, SAMPLE_CHARS };
