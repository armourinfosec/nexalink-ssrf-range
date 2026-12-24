'use strict';
// The connectors service console: a small status page the service keeps on loopback (127.0.0.1:8005 and ::1:8005)
// for whoever is on the box. It shows the runtime, the operations, the recent job count and the connector signing
// settings, including the secret connectors use to sign outgoing connector requests (slot
// connectors.console.signing_secret). It never listens on another interface.
const { serveLoopback } = require('worker.js');

const PORT = 8005;
const SECRET_SLOT = 'connectors.console.signing_secret';

function esc(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function settings(worker) {
  return {
    service: 'connectors',
    environment: 'production',
    node: process.versions.node,
    uptime_s: Math.round((Date.now() - worker.started) / 1000),
    operations: Object.keys(worker.ops).length,
    signing: {
      algorithm: 'HMAC-SHA256',
      header: 'X-Connector-Signature',
      key_id: 'conn-sig-2026-12',
      signing_secret: worker.slots[SECRET_SLOT] || '',
      rotated_at: '2026-12-01T06:00:00Z',
    },
    outbound: { user_agent: 'NexaLink-Connectors/2.14', connect_timeout_ms: 5000, max_redirects: 3 },
  };
}

function page(worker) {
  const s = settings(worker);
  const rows = [
    ['Service', s.service], ['Environment', s.environment], ['Runtime', `node ${s.node}`], ['Uptime', `${s.uptime_s} s`],
    ['Operations', s.operations], ['Signing algorithm', s.signing.algorithm], ['Signature header', s.signing.header],
    ['Key id', s.signing.key_id], ['Signing secret', s.signing.signing_secret], ['Rotated', s.signing.rotated_at],
  ].map(([k, v]) => `<tr><th>${esc(k)}</th><td><code>${esc(v)}</code></td></tr>`).join('');
  return '<!doctype html><html><head><meta charset="utf-8"><title>connectors · service console</title>'
    + '<style>body{font:14px system-ui,sans-serif;margin:2rem;color:#1d2a22}th{text-align:left;padding:.3rem 1rem .3rem 0;'
    + 'color:#5b6b61;font-weight:500}code{background:#eef3ef;padding:.1rem .3rem;border-radius:4px}</style></head><body>'
    + '<h1>connectors · service console</h1><p>Loopback only. JSON at <a href="/config">/config</a>.</p>'
    + `<table>${rows}</table></body></html>`;
}

function handler(worker) {
  return (req, res) => {
    const path = (req.url || '/').split('?')[0];
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain', Allow: 'GET, HEAD' });
      res.end('method not allowed\n');
      return;
    }
    if (path === '/' || path === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', Server: 'connectors-console' });
      res.end(req.method === 'HEAD' ? undefined : page(worker));
      return;
    }
    if (path === '/config' || path === '/config.json') {
      res.writeHead(200, { 'Content-Type': 'application/json', Server: 'connectors-console' });
      res.end(req.method === 'HEAD' ? undefined : JSON.stringify(settings(worker), null, 2));
      return;
    }
    if (path === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found\n');
  };
}

function start(worker, port = PORT) {
  serveLoopback(handler(worker), port);
}

module.exports = { start, handler, settings, PORT, SECRET_SLOT };
