'use strict';
// Isolation probe for the Node.js worker (see services/_shared/python/nexalink_common/probe.py for the format).
const dns = require('node:dns');
const http = require('node:http');
const net = require('node:net');

const TIMEOUT = 2000;

function tcp(host, port) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port, timeout: TIMEOUT });
    const done = (r) => { s.destroy(); resolve(r); };
    s.on('connect', () => done({ result: 'connected' }));
    s.on('timeout', () => done({ result: 'timeout' }));
    s.on('error', (e) => {
      if (e.code === 'ECONNREFUSED') return done({ result: 'refused' });
      if (['ENETUNREACH', 'EHOSTUNREACH', 'EADDRNOTAVAIL', 'EAFNOSUPPORT'].includes(e.code)) return done({ result: 'unreachable', code: e.code });
      return done({ result: 'error', code: e.code });
    });
  });
}

function resolve(name) {
  return new Promise((res) => dns.lookup(name, { all: true }, (err, addrs) => {
    if (err) return res({ result: 'failed', detail: err.code });
    return res({ result: 'resolved', addresses: addrs.map((a) => a.address).sort() });
  }));
}

function get(url) {
  return new Promise((res) => {
    const req = http.get(url, { timeout: TIMEOUT }, (r) => {
      let body = '';
      r.on('data', (c) => { body += c; });
      r.on('end', () => res({ result: 'status', status: r.statusCode, body: body.slice(0, 200) }));
    });
    req.on('timeout', () => { req.destroy(); res({ result: 'failed', detail: 'timeout' }); });
    req.on('error', (e) => res({ result: 'failed', detail: e.code || e.message }));
  });
}

(async () => {
  for (const target of process.argv.slice(2)) {
    const i = target.indexOf(':');
    const kind = target.slice(0, i); const rest = target.slice(i + 1);
    let out;
    if (kind === 'tcp') {
      const j = rest.lastIndexOf(':');
      out = await tcp(rest.slice(0, j).replace(/^\[|\]$/g, ''), Number(rest.slice(j + 1)));
    } else if (kind === 'dns') out = await resolve(rest);
    else if (kind === 'http') out = await get(rest);
    else out = { result: 'error', detail: 'unknown probe kind' };
    process.stdout.write(JSON.stringify({ target, ...out }) + '\n');
  }
})();
