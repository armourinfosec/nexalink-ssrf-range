'use strict';
// NexaLink connectors service: integration connectors, OAuth discovery, uptime and keyword monitors, status pages,
// webmentions and the legacy diagnostics, monitor and directory SOAP back ends (Node.js http, url.parse and fetch).
const fs = require('node:fs');
const path = require('node:path');
const { Worker, interfaceAddress } = require('worker.js');

const worker = new Worker('connectors', 'node', { node: process.versions.node, undici: process.versions.undici }, 'optional');
const opsDir = path.join(__dirname, 'ops');
for (const file of fs.readdirSync(opsDir).filter((f) => f.endsWith('.js')).sort()) {
  const mod = require(path.join(opsDir, file));
  if (typeof mod.register === 'function') mod.register(worker);
}
const host = interfaceAddress(process.env.APP_NET);
worker.serve(host, 7000);
process.stdout.write(`connectors: RPC on ${host}:7000, ${Object.keys(worker.ops).length} operations, labs ${worker.labs().join(',')}\n`);
