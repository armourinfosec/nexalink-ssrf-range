'use strict';
// NexaLink worker runtime for Node.js (connectors). Same contract as services/_shared/python/nexalink_worker:
// RPC on the appnet address :7000, jobs one at a time, observations to the validator, control API for the validator.
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');

const JOB_TIMEOUT_MS = 15000;

function readSecrets() {
  const out = {};
  try {
    const text = fs.readFileSync(3, 'utf8');
    for (const line of text.split('\n')) {
      const i = line.indexOf('=');
      if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
    fs.closeSync(3);
  } catch (_) { /* started without netinit (unit tests) */ }
  return out;
}

class OpError extends Error {
  constructor(message, kind = 'error', status = 422, detail = {}) {
    super(message);
    this.kind = kind; this.status = status; this.detail = detail;
  }
}

function interfaceAddress(prefix) {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list || []) {
      if (a.family === 'IPv4' && a.address.startsWith(prefix + '.')) return a.address;
    }
  }
  throw new Error(`no interface address in ${prefix}.0/24`);
}

function processStatus(pid = 'self') {
  const out = {};
  try {
    for (const line of fs.readFileSync(`/proc/${pid}/status`, 'utf8').split('\n')) {
      const [k, v] = line.split(':');
      if (['Uid', 'Gid', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb', 'NoNewPrivs'].includes(k)) out[k] = (v || '').trim();
    }
  } catch (_) { /* ignore */ }
  return out;
}

function selfReport() {
  const status = processStatus();
  let ro = true;
  try { fs.writeFileSync('/.nexalink-rw-probe', ''); fs.unlinkSync('/.nexalink-rw-probe'); ro = false; } catch (_) { /* read-only */ }
  const empty = ['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'].every((k) => parseInt(status[k] || '1', 16) === 0);
  let resolvers = [];
  try { resolvers = fs.readFileSync('/etc/resolv.conf', 'utf8').split('\n').filter((l) => l.startsWith('nameserver')).map((l) => l.split(/\s+/)[1]); } catch (_) { /* none */ }
  return { uid: process.getuid(), gid: process.getgid(), groups: process.getgroups(), status, capabilities_empty: empty,
    no_new_privs: status.NoNewPrivs === '1', root_read_only: ro, resolvers, pid: process.pid, pid1: processStatus('1') };
}

function readBody(req, limit = 4 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function send(res, status, body, headers = {}) {
  const data = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  const h = { 'Content-Length': data.length, ...headers };
  if (!h['Content-Type']) h['Content-Type'] = (typeof body === 'object' && !Buffer.isBuffer(body)) ? 'application/json' : 'text/plain; charset=utf-8';
  res.writeHead(status, h);
  res.end(data);
}

class Observer {
  constructor(baseUrl, token, worker) { this.url = new URL('/v1/observe', baseUrl); this.token = token; this.worker = worker; }
  post(kind, payload) {
    return new Promise((resolve) => {
      const body = Buffer.from(JSON.stringify({ kind, worker: this.worker, ...payload }));
      const req = http.request(this.url, { method: 'POST', timeout: 3000, headers: { 'Content-Type': 'application/json', 'Content-Length': body.length, 'X-Observer-Token': this.token } }, (res) => { res.resume(); res.on('end', resolve); });
      req.on('error', (e) => { process.stderr.write(`observer: ${kind} not delivered (${e.message})\n`); resolve(); });
      req.on('timeout', () => { req.destroy(); });
      req.end(body);
    });
  }
}

class Worker {
  constructor(name, engine, versions, imdsPolicy = 'optional') {
    this.name = name; this.engine = engine; this.versions = versions; this.imdsPolicy = imdsPolicy;
    this.ops = {}; this.modes = {}; this.slots = {}; this.generations = {};
    this.resetHooks = []; this.seedHooks = [];
    this.secrets = readSecrets();
    this.defaultMode = process.env.NEXALINK_DEFAULT_MODE || 'vulnerable';
    this.observer = new Observer(process.env.VALIDATOR_OBSERVER_URL || 'http://validator:7101', this.secrets.OBSERVER_TOKEN || '', name);
    this.queue = Promise.resolve();
    this.started = Date.now();
  }

  labOp(name, lab, vulnerable, secure) { this.ops[name] = { name, lab, vulnerable, secure }; if (!this.modes[lab]) this.modes[lab] = this.defaultMode; }
  baselineOp(name, fn) { this.ops[name] = { name, lab: null, baseline: fn }; }
  labs() { return [...new Set(Object.values(this.ops).map((o) => o.lab).filter(Boolean))].sort(); }

  // One job at a time per worker: every job waits for the previous one.
  run(opName, params, actor, trigger = 'interactive', baseline = false) {
    const job = this.queue.then(() => this._run(opName, params || {}, actor || {}, trigger, baseline));
    this.queue = job.catch(() => {});
    return job;
  }

  async _run(opName, params, actor, trigger, baseline) {
    const op = this.ops[opName];
    if (!op) return [404, { ok: false, error: 'unknown operation', error_kind: 'unknown_op' }];
    let fn; let lab = null; let mode = 'secure';
    if (baseline || !op.lab) { fn = op.baseline || op.secure; } else {
      lab = op.lab; mode = this.modes[lab] || this.defaultMode; fn = mode === 'vulnerable' ? op.vulnerable : op.secure;
    }
    const ctx = { worker: this, jobId: crypto.randomBytes(8).toString('hex'), op: opName, lab, mode, params, actor, trigger,
      fetches: [], extraOutput: [], slot: (n, d = '') => (this.slots[n] !== undefined ? this.slots[n] : d),
      record: (f) => { if (ctx.fetches.length < 400) ctx.fetches.push({ at: Date.now() / 1000, ...f }); },
      output: (t) => ctx.extraOutput.push(t), get secure() { return mode === 'secure'; } };
    const started = Date.now() / 1000;
    let status = 200; let result; let errorKind = null;
    if (lab) await this.observer.post('job.start', { job_id: ctx.jobId, lab, op: opName, mode, trigger, actor, started_at: started, inputs: params });
    try {
      const data = await Promise.race([fn(ctx, params, actor), new Promise((_, rej) => setTimeout(() => rej(new OpError('The request took too long.', 'timeout', 504)), JOB_TIMEOUT_MS))]);
      result = { ok: true, result: data === undefined ? {} : data };
    } catch (e) {
      if (e instanceof OpError) { errorKind = e.kind; status = e.status; result = { ok: false, error: e.message, error_kind: e.kind, detail: e.detail }; } else {
        process.stderr.write(`${this.name}: ${e && e.stack}\n`); errorKind = 'internal'; status = 500;
        result = { ok: false, error: 'Something went wrong. Try again later.', error_kind: 'internal' };
      }
    }
    const ended = Date.now() / 1000;
    if (lab) {
      for (const f of ctx.fetches) await this.observer.post('fetch', { job_id: ctx.jobId, lab, ...f });
      const text = [JSON.stringify(result)].concat(ctx.extraOutput).join('\n').slice(0, 262144);
      await this.observer.post('output', { job_id: ctx.jobId, lab, text });
      await this.observer.post('job.end', { job_id: ctx.jobId, lab, ended_at: ended, ok: !!result.ok, error_kind: errorKind });
    }
    result.meta = { op: opName, mode, job_id: ctx.jobId, elapsed_ms: Math.round((ended - started) * 1000), error_kind: errorKind };
    return [status, result];
  }

  info() {
    const labs = {};
    for (const lab of this.labs()) labs[lab] = { mode: this.modes[lab] || this.defaultMode, generation: this.generations[lab] || 0 };
    const operations = {};
    for (const [k, v] of Object.entries(this.ops)) operations[k] = v.lab;
    return { service: this.name, engine: this.engine, versions: this.versions, imds_policy: this.imdsPolicy, labs, operations,
      slots: Object.keys(this.slots).sort(), process: selfReport(), uptime_s: Math.round((Date.now() - this.started) / 1000) };
  }

  checkKey(req, header, secret, hashed) {
    const given = req.headers[header.toLowerCase()] || '';
    const want = this.secrets[secret] || '';
    if (!given || !want) return false;
    const a = Buffer.from(hashed ? crypto.createHash('sha256').update(given).digest('hex') : given);
    const b = Buffer.from(want);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  async handle(req, res) {
    const url = new URL(req.url, 'http://worker');
    let body = Buffer.alloc(0);
    try { body = await readBody(req); } catch (_) { return send(res, 413, { error: 'request too large' }); }
    const json = () => { try { return body.length ? JSON.parse(body.toString('utf8')) : {}; } catch (_) { return null; } };
    if (req.method === 'GET' && url.pathname === '/healthz') return send(res, 200, { ok: true, service: this.name, engine: this.engine, client_versions: this.versions, imds_policy: this.imdsPolicy });
    let m = url.pathname.match(/^\/v1\/(ops|baseline)\/([a-z0-9_.-]+)$/);
    if (m && req.method === 'POST') {
      if (!this.checkKey(req, 'X-NexaLink-Service-Key', 'SERVICE_KEY_SHA256', true)) return send(res, 403, { error: 'forbidden' });
      const b = json(); if (b === null) return send(res, 400, { error: 'invalid JSON body' });
      const [status, result] = await this.run(m[2], b.params || {}, b.actor || {}, b.trigger || 'interactive', m[1] === 'baseline');
      return send(res, status, result);
    }
    if (url.pathname.startsWith('/v1/control/')) {
      if (!this.checkKey(req, 'X-NexaLink-Control-Key', 'CONTROL_KEY', false)) return send(res, 403, { error: 'forbidden' });
      const b = json() || {};
      if (req.method === 'GET' && /^\/v1\/control\/(status|info)$/.test(url.pathname)) return send(res, 200, this.info());
      if (req.method === 'POST' && url.pathname === '/v1/control/seed') { this.applySlots(b.slots); return send(res, 200, { ok: true }); }
      m = url.pathname.match(/^\/v1\/control\/labs\/([a-z0-9-]+)\/(reset|mode)$/);
      if (m && req.method === 'POST') {
        const lab = m[1];
        if (m[2] === 'reset') {
          this.applySlots(b.slots);
          for (const h of this.resetHooks) await h(lab);
          this.generations[lab] = (this.generations[lab] || 0) + 1;
          if (b.mode === 'vulnerable' || b.mode === 'secure') this.modes[lab] = b.mode;
          return send(res, 200, { ok: true, lab, mode: this.modes[lab] });
        }
        if (!['vulnerable', 'secure'].includes(b.mode)) return send(res, 400, { error: 'mode must be vulnerable or secure' });
        if (lab !== 'all' && !this.labs().includes(lab)) return send(res, 404, { error: 'unknown lab' });
        for (const l of (lab === 'all' ? this.labs() : [lab])) this.modes[l] = b.mode;
        return send(res, 200, { ok: true, lab, mode: b.mode });
      }
    }
    return send(res, 404, { error: 'not found' });
  }

  applySlots(slots) {
    for (const [k, v] of Object.entries(slots || {})) this.slots[String(k)] = String(v);
    for (const h of this.seedHooks) h(slots || {});
  }

  serve(host, port = 7000) {
    const server = http.createServer((req, res) => { this.handle(req, res).catch((e) => { process.stderr.write(String(e && e.stack) + '\n'); try { send(res, 500, { error: 'internal error' }); } catch (_) { /* gone */ } }); });
    server.keepAliveTimeout = 5000;
    server.listen(port, host);
    return server;
  }
}

function serveLoopback(handler, port) {
  // A loopback-only console: 127.0.0.1 and ::1, never another interface.
  for (const host of ['127.0.0.1', '::1']) {
    const s = http.createServer(handler);
    s.on('error', (e) => process.stderr.write(`console ${host}:${port}: ${e.message}\n`));
    s.listen(port, host);
  }
}

module.exports = { Worker, OpError, interfaceAddress, send, readBody, serveLoopback, selfReport };
