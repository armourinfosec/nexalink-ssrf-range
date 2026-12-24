// The Node engines NexaLink's vulnerable connectors code uses, each recording what it reached into the job's
// ctx (ctx.record), for the validator's evidence line. None applies the destination policy: secure code uses
// safe-fetch.js.
//
// httpGet(urlString, {timeout, headers, maxBytes, ctx}) — http.get / https.get with the URL string, which parse it
//   with WHATWG URL and resolve the name on their own (every numeric host form reaches its address); records the
//   socket's remoteAddress.
// fetchFollow(url, {method, headers, body, timeout, maxBytes, ctx}) — global fetch (undici) with redirect: 'follow';
//   undici does not expose the peer address, so it records the final URL and status.
// Both return their errors in the result instead of throwing.
'use strict';
const http = require('node:http');
const https = require('node:https');

const MAX_BYTES = 2 * 1024 * 1024;

function record(ctx, fields) {
  if (ctx && typeof ctx.record === 'function') ctx.record(fields);
}

function hostPort(urlString) {
  try {
    const u = new URL(urlString);
    return { host: u.hostname, port: u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80) };
  } catch {
    return { host: null, port: null };
  }
}

function httpGet(urlString, opts = {}) {
  const timeout = opts.timeout ?? 10000;
  const maxBytes = opts.maxBytes ?? MAX_BYTES;
  const ctx = opts.ctx || null;
  const result = { status: 0, headers: {}, body: Buffer.alloc(0), remoteAddress: '', remotePort: 0, error: '',
    truncated: false };
  const { host, port } = hostPort(urlString);
  return new Promise((resolve) => {
    let finished = false;
    const done = () => {
      if (finished) return;
      finished = true;
      record(ctx, { client: 'http.get', url: String(urlString).slice(0, 512), host, port,
        connected: result.remoteAddress || null, connected_port: result.remotePort || null,
        status: result.status || null, error: result.error || null });
      resolve(result);
    };
    let req;
    try {
      const mod = String(urlString).toLowerCase().startsWith('https:') ? https : http;
      req = mod.get(urlString, { headers: opts.headers || {}, agent: false }, (res) => {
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
      result.error = e.code || e.message;   // ERR_INVALID_URL, ERR_INVALID_PROTOCOL, …
      done();
      return;
    }
    req.on('socket', (sock) => sock.once('connect', () => {
      result.remoteAddress = (sock.remoteAddress || '').replace(/^::ffff:/, '');
      result.remotePort = sock.remotePort || 0;
    }));
    req.setTimeout(timeout, () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', (e) => {
      if (!result.truncated && !result.error) result.error = e.code || e.message;
      if (!result.status) done();
    });
  });
}

async function fetchFollow(url, opts = {}) {
  const timeout = opts.timeout ?? 10000;
  const maxBytes = opts.maxBytes ?? MAX_BYTES;
  const ctx = opts.ctx || null;
  const result = { status: 0, headers: {}, body: Buffer.alloc(0), url: String(url), redirected: false, error: '',
    truncated: false };
  const { host, port } = hostPort(url);
  try {
    const res = await fetch(url, { method: opts.method || 'GET', headers: opts.headers || {}, body: opts.body,
      redirect: 'follow', signal: AbortSignal.timeout(timeout) });
    result.status = res.status;
    result.headers = Object.fromEntries(res.headers.entries());
    result.url = res.url || String(url);
    result.redirected = res.redirected;
    const chunks = []; let size = 0;
    if (res.body) {
      for await (const chunk of res.body) {
        const buf = Buffer.from(chunk);
        if (size + buf.length > maxBytes) {
          chunks.push(buf.subarray(0, Math.max(0, maxBytes - size)));
          result.truncated = true;
          break;
        }
        size += buf.length; chunks.push(buf);
      }
    }
    result.body = Buffer.concat(chunks);
  } catch (e) {
    const cause = e && e.cause;
    result.error = (cause && (cause.code || cause.message)) || e.name || String(e);
  }
  const final = hostPort(result.url);
  record(ctx, { client: 'fetch', url: String(url).slice(0, 512), host, port, final_url: result.url.slice(0, 512),
    final_host: final.host, final_port: final.port, redirected: result.redirected, status: result.status || null,
    connected: null, error: result.error || null });
  return result;
}

module.exports = { httpGet, fetchFollow, MAX_BYTES };
