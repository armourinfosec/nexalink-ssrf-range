'use strict';
// Helpers shared by the connectors operations in a-*.js (no operations of its own).
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { OpError } = require('worker.js');
const { FetchRefused, USER_MESSAGE } = require('safe-fetch.js');

const MAX_URL = 2048;

function refused() {
  return new OpError(USER_MESSAGE, 'refused');
}

function requireUrl(value, what = 'a URL') {
  const s = typeof value === 'string' ? value.trim() : '';
  if (!s) throw new OpError(`Enter ${what}.`, 'invalid');
  if (s.length > MAX_URL) throw new OpError('That URL is too long.', 'invalid');
  return s;
}

// safeFetch refusals become the one refusal the user sees (R8); anything else stays what it was.
async function viaPolicy(fn) {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof FetchRefused) throw refused();
    throw e;
  }
}

function text(buf, limit) {
  return Buffer.from(buf || Buffer.alloc(0)).subarray(0, limit).toString('utf8');
}

function contentType(headers) {
  const v = (headers || {})['content-type'];
  return String(Array.isArray(v) ? v[0] : (v || '')).split(';')[0].trim().toLowerCase();
}

const CLASSES = [
  [/^ECONNREFUSED$/, 'refused'],
  [/^(ETIMEDOUT|ESOCKETTIMEDOUT|ECONNABORTED|timeout)$/, 'timed_out'],
  [/^(EHOSTUNREACH|ENETUNREACH|EHOSTDOWN|ENETDOWN|EADDRNOTAVAIL)$/, 'unreachable'],
  [/^(ENOTFOUND|EAI_AGAIN|EAI_FAIL|EAI_NONAME|ENODATA)$/, 'unknown_host'],
  [/^(ECONNRESET|EPIPE|HPE_.*|ERR_STREAM_PREMATURE_CLOSE|socket hang up)$/, 'invalid_response'],
  [/^(ERR_INVALID_URL|ERR_INVALID_PROTOCOL|ERR_UNESCAPED_CHARACTERS|ERR_INVALID_HTTP_TOKEN|ERR_INVALID_CHAR)$/, 'invalid_url'],
];

function errorClass(code) {
  for (const [re, name] of CLASSES) if (re.test(String(code || ''))) return name;
  return code ? 'error' : '';
}

function record(ctx, fields) {
  if (ctx && typeof ctx.record === 'function') ctx.record(fields);
}

// probe(url): http.get / https.get with the URL string, as a monitor sends it. `timeout` covers the connection
// attempt and every idle gap after it; `total` bounds the whole exchange. Reports the peer address of the
// connection, or of the attempt the peer refused, and an error class.
function probe(urlString, opts = {}) {
  const timeout = opts.timeout ?? 5000;
  const total = opts.total ?? Math.max(timeout, 10000);
  const maxBytes = opts.maxBytes ?? 1024 * 1024;
  const ctx = opts.ctx || null;
  const started = Date.now();
  const result = { status: 0, headers: {}, body: Buffer.alloc(0), address: '', port: 0, error: '', error_class: '',
    elapsed_ms: 0, truncated: false };
  let host = null; let port = null;
  try {
    const u = new URL(urlString);
    host = u.hostname.replace(/^\[|\]$/g, '');
    port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
  } catch { /* the client reports it */ }
  return new Promise((resolve) => {
    let finished = false; let timer = null;
    const done = () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      result.elapsed_ms = Date.now() - started;
      if (!result.address && host && net.isIP(host)) { result.address = host; result.port = port || 0; }
      result.error_class = result.error ? errorClass(result.error) : '';
      record(ctx, { client: 'http.get', url: String(urlString).slice(0, 512), host, port,
        connected: result.status ? (result.address || null) : null, connected_port: result.status ? (result.port || null) : null,
        status: result.status || null, error: result.error || null });
      resolve(result);
    };
    let req;
    try {
      const mod = String(urlString).trim().toLowerCase().startsWith('https:') ? https : http;
      req = mod.get(urlString, { headers: opts.headers || {}, agent: false, timeout }, (res) => {
        result.status = res.statusCode;
        result.headers = res.headers;
        const chunks = []; let size = 0;
        res.on('data', (chunk) => {
          if (size + chunk.length > maxBytes) {
            chunks.push(chunk.subarray(0, Math.max(0, maxBytes - size)));
            size = maxBytes; result.truncated = true;
            req.destroy();
            return;
          }
          size += chunk.length; chunks.push(chunk);
        });
        const finish = () => { result.body = Buffer.concat(chunks); done(); };
        res.on('end', finish);
        res.on('close', finish);
        res.on('error', finish);
      });
    } catch (e) {
      result.error = e.code || e.message;
      done();
      return;
    }
    timer = setTimeout(() => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), total);
    req.on('socket', (sock) => sock.once('connect', () => {
      result.address = (sock.remoteAddress || '').replace(/^::ffff:/, '');
      result.port = sock.remotePort || 0;
    }));
    req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', (e) => {
      if (!result.address && e.address) { result.address = String(e.address).replace(/^::ffff:/, ''); result.port = e.port || 0; }
      if (!result.truncated && !result.error) result.error = e.code || e.message;
      if (!result.status) done();
    });
  });
}

// Run fn over items with at most `limit` at a time, keeping the order of the results.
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

module.exports = { refused, requireUrl, viaPolicy, text, contentType, errorClass, probe, pool, MAX_URL };
