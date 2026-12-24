'use strict';
// Status-page widgets (GraphQL subscribeStatusPage(input: {url})): NexaLink follows a partner's status page
// (Statuspage-style summary JSON) and refreshes the widget every 10 seconds from the connectors service.
const dns = require('node:dns');
const net = require('node:net');
const crypto = require('node:crypto');
const { httpGet } = require('clients.js');
const { safeFetch } = require('safe-fetch.js');
const { OpError, policy, refused, sample, parseJson } = require('./b-common.js');

const LAB = 'gql-vh-03-status-page-ttl';
const POLL_INTERVAL_MS = 10000;
const MIN_TTL_S = 30;
const LIFETIME_MS = 10 * 60 * 1000;
const PER_WORKSPACE = 3;
const MAX_WIDGETS = 12;
const WIDGETS = new Map();   // id -> widget (memory only: widgets are re-created after a restart)

function summarise(res) {
  const doc = parseJson(res.body);
  const components = Array.isArray(doc && doc.components) ? doc.components.slice(0, 20).map((c) => ({
    name: String((c && c.name) || ''), status: String((c && c.status) || '') })) : [];
  return {
    http_status: res.status,
    page: String((doc && doc.page && doc.page.name) || ''),
    indicator: String((doc && doc.status && doc.status.indicator) || ''),
    description: String((doc && doc.status && doc.status.description) || (doc ? '' : 'The status page did not answer with JSON.')),
    components,
    payload: sample(res.body, 4096),
  };
}

function view(w) {
  return { id: w.id, name: w.name, url: w.url, workspace: w.workspace, poll_interval_s: POLL_INTERVAL_MS / 1000,
    created_at: new Date(w.created).toISOString(), last_polled_at: w.polledAt ? new Date(w.polledAt).toISOString() : null,
    polls: w.polls, error: w.error, ...(w.last || { http_status: null, page: '', indicator: '', description: '',
      components: [], payload: '' }) };
}

function newWidget(params) {
  const url = String(params.url || '');
  let parsed;
  try { parsed = new URL(url); } catch (_) { throw new OpError('Enter the full address of the status page summary.', 'invalid', 400); }
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new OpError('Enter the full address of the status page summary.', 'invalid', 400);
  return { id: `spw_${crypto.randomBytes(6).toString('hex')}`, url, host: parsed.hostname,
    name: String(params.name || parsed.hostname).slice(0, 80), workspace: String(params.workspace || ''),
    created: Date.now(), polledAt: 0, nextAt: 0, polls: 0, last: null, error: '', running: false };
}

function keep(w) {
  const mine = [...WIDGETS.values()].filter((x) => x.workspace === w.workspace).sort((a, b) => a.created - b.created);
  while (mine.length >= PER_WORKSPACE) WIDGETS.delete(mine.shift().id);
  const all = [...WIDGETS.values()].sort((a, b) => a.created - b.created);
  while (all.length >= MAX_WIDGETS) WIDGETS.delete(all.shift().id);
  WIDGETS.set(w.id, w);
}

function stored(w, res) {
  w.last = summarise(res);
  w.error = '';
  w.polls += 1;
  w.polledAt = Date.now();
  w.nextAt = w.polledAt + POLL_INTERVAL_MS;
  return view(w);
}

function failed(w, message) {
  w.error = message;
  w.polls += 1;
  w.polledAt = Date.now();
  w.nextAt = w.polledAt + POLL_INTERVAL_MS;
}

function widgetFor(params) {
  const w = WIDGETS.get(String(params.id || ''));
  if (!w) throw new OpError('That status widget no longer exists.', 'not_found', 404);
  return w;
}

// @region gql-vh-03-status-page-ttl-vulnerable
// At subscription time the name must publish a TTL of at least 30 seconds and every address it has must be
// public. That check happens once. The poller then hands the stored URL to http.get every 10 seconds, which
// resolves the name again each time and connects wherever it points by then.
async function subscribeVulnerable(ctx, params) {
  const w = newWidget(params);
  const pol = policy();
  let addresses;
  if (net.isIP(w.host)) {
    addresses = [w.host];
  } else {
    let answers;
    try { answers = await dns.promises.resolve4(w.host, { ttl: true }); } catch (_) {
      throw new OpError('That status page host does not resolve.', 'invalid', 422);
    }
    if (!answers.length || answers.some((a) => a.ttl < MIN_TTL_S)) {
      throw new OpError(`Status page hosts must publish a DNS TTL of at least ${MIN_TTL_S} seconds.`, 'invalid', 422);
    }
    addresses = answers.map((a) => a.address);
  }
  if (!addresses.every((a) => pol.allowsAddress(a))) throw new OpError('That status page address is not allowed.', 'denied', 422);
  const res = await httpGet(w.url, { timeout: 5000, maxBytes: 262144, ctx });
  if (!res.status) throw new OpError('The status page did not answer.', 'unreachable', 422);
  keep(w);
  return stored(w, res);
}

async function pollVulnerable(ctx, params) {
  const w = widgetFor(params);
  const res = await httpGet(w.url, { timeout: 5000, maxBytes: 262144, ctx });
  if (!res.status) { failed(w, 'The status page did not answer.'); return view(w); }
  return stored(w, res);
}
// @endregion gql-vh-03-status-page-ttl-vulnerable

// @region gql-vh-03-status-page-ttl-secure
// R9: the stored URL is checked again at every use. Each poll goes through safe-fetch.js, which resolves the
// name, refuses any denied address and connects to the address it checked (R2–R4).
async function subscribeSecure(ctx, params) {
  const w = newWidget(params);
  let res;
  try { res = await safeFetch(w.url, { purpose: 'json', ctx }); } catch (e) { throw refused(e); }
  keep(w);
  return stored(w, res);
}

async function pollSecure(ctx, params) {
  const w = widgetFor(params);
  try {
    return stored(w, await safeFetch(w.url, { purpose: 'json', ctx }));
  } catch (e) {
    const err = refused(e);
    if (err !== e) failed(w, err.message);
    throw err;
  }
}
// @endregion gql-vh-03-status-page-ttl-secure

async function widgets(_ctx, params) {
  const now = Date.now();
  for (const w of [...WIDGETS.values()]) if (now - w.created > LIFETIME_MS) WIDGETS.delete(w.id);
  return { widgets: [...WIDGETS.values()].filter((w) => w.workspace === String(params.workspace || ''))
    .sort((a, b) => a.created - b.created).map(view) };
}

// The poller: every second, refresh the widgets that are due, one job each (trigger "scheduled").
function startPoller(worker) {
  const timer = setInterval(() => {
    const now = Date.now();
    for (const w of [...WIDGETS.values()]) {
      if (now - w.created > LIFETIME_MS) { WIDGETS.delete(w.id); continue; }
      if (w.running || !w.nextAt || w.nextAt > now) continue;
      w.running = true;
      worker.run('gql.status_page_poll', { id: w.id }, { workspace: w.workspace }, 'scheduled')
        .catch(() => {})
        .finally(() => { w.running = false; if (w.nextAt <= Date.now()) w.nextAt = Date.now() + POLL_INTERVAL_MS; });
    }
  }, 1000);
  if (typeof timer.unref === 'function') timer.unref();
  return timer;
}

function register(worker) {
  worker.labOp('gql.status_page_subscribe', LAB, subscribeVulnerable, subscribeSecure);
  worker.labOp('gql.status_page_poll', LAB, pollVulnerable, pollSecure);
  worker.baselineOp('gql.status_page_widgets', widgets);
  worker.resetHooks.push(async (lab) => { if (lab === LAB) WIDGETS.clear(); });
  if (process.env.NODE_ENV !== 'test') startPoller(worker);
}

module.exports = { register, LAB, WIDGETS, subscribeVulnerable, subscribeSecure, pollVulnerable, pollSecure, widgets,
  startPoller, POLL_INTERVAL_MS };
