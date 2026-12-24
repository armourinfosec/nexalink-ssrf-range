'use strict';
// Uptime and keyword monitors: Bulk check and New monitor (bas-03), the keyword check (bld-01), the API's monitor
// check (rest-07, batched through POST /api/v2/batch), and the two CI business actions (connect, approve), which
// call the company's own CI server at a fixed address.
const http = require('node:http');
const { OpError } = require('worker.js');
const { safeFetch, FetchRefused, USER_MESSAGE } = require('safe-fetch.js');
const { refused, requireUrl, probe, pool, MAX_URL } = require('./a-common.js');

const MAX_BULK = 50;
const PARALLEL = 10;
const MAX_KEYWORD = 200;
// Refusals of the destination policy (as opposed to a site that is simply down or does not resolve).
const POLICY_REASONS = new Set(['scheme', 'parse', 'userinfo', 'host', 'address', 'port', 'redirect']);
const HEADERS = { 'User-Agent': 'NexaLink-Monitor/2.14 (+https://nexalink.example/bot)', Accept: '*/*' };

function urlList(value) {
  const raw = Array.isArray(value) ? value : String(value || '').split(/\r?\n/);
  const urls = raw.map((u) => String(u).trim()).filter(Boolean);
  if (!urls.length) throw new OpError('Enter at least one address.', 'invalid');
  if (urls.length > MAX_BULK) throw new OpError(`Check at most ${MAX_BULK} addresses at once.`, 'invalid');
  if (urls.some((u) => u.length > MAX_URL)) throw new OpError('One of the addresses is too long.', 'invalid');
  return urls;
}

function requireKeyword(value) {
  const k = typeof value === 'string' ? value : '';
  if (!k.trim()) throw new OpError('Enter a keyword.', 'invalid');
  if (k.length > MAX_KEYWORD) throw new OpError(`Keep the keyword under ${MAX_KEYWORD} characters.`, 'invalid');
  return k;
}

function isUp(status) {
  return status >= 200 && status < 400;
}

function probeRow(url, r) {
  const up = isUp(r.status);
  return { url, status: up ? 'up' : 'down', http_status: r.status || null, response_ms: r.elapsed_ms,
    error_class: up ? '' : (r.status ? 'http_error' : (r.error_class || 'error')), address: r.address || '' };
}

function policyRefusal(e) {
  return e instanceof FetchRefused && POLICY_REASONS.has(e.reason);
}

// The secure check of one address: safeFetch, and one plain "Down" for every failure (R8). Returns the row and
// whether the destination policy refused it.
async function safeRow(url, ctx) {
  const started = Date.now();
  try {
    const r = await safeFetch(url, { purpose: 'generic', ctx, headers: HEADERS });
    const up = isUp(r.status);
    return [{ url, status: up ? 'up' : 'down', http_status: r.status, response_ms: Date.now() - started,
      error_class: up ? '' : 'http_error', address: up ? (r.connected || '') : '' }, false, r];
  } catch (e) {
    return [{ url, status: 'down', http_status: null, response_ms: null, error_class: '', address: '' }, policyRefusal(e), null];
  }
}

// @region bas-03-unlisted-host-vulnerable
// Bulk check and New monitor: http.get on every address, 1.5 s to connect, 10 at a time, no destination check.
// Each row shows Up or Down, the time, the address that answered (or refused) and why a check failed: refused,
// timed out, unreachable, invalid response. That is enough to map the internal network and its open ports.
async function bulkCheckVulnerable(ctx, params) {
  const urls = urlList(params.urls);
  const results = await pool(urls, PARALLEL, async (url) => probeRow(url,
    await probe(url, { timeout: 1500, total: 5000, ctx, maxBytes: 64 * 1024, headers: HEADERS })));
  return { checked: results.length, results };
}

async function createMonitorVulnerable(ctx, params) {
  const url = requireUrl(params.url);
  return probeRow(url, await probe(url, { timeout: 5000, total: 10000, ctx, maxBytes: 64 * 1024, headers: HEADERS }));
}
// @endregion bas-03-unlisted-host-vulnerable

// @region bas-03-unlisted-host-secure
// safeFetch for every address: internal destinations are refused before a packet is sent, and every failure is
// the same "Down" without a reason or an address (R8). A refused address fails the job (the rows travel in the
// error's detail, so the page looks the same) and a refused new monitor is not created.
async function bulkCheckSecure(ctx, params) {
  const urls = urlList(params.urls);
  const rows = await pool(urls, PARALLEL, (url) => safeRow(url, ctx));
  const results = rows.map(([row]) => row);
  if (rows.some(([, wasRefused]) => wasRefused)) {
    throw new OpError(USER_MESSAGE, 'refused', 422, { checked: results.length, results });
  }
  return { checked: results.length, results };
}

async function createMonitorSecure(ctx, params) {
  const url = requireUrl(params.url);
  const [row, wasRefused] = await safeRow(url, ctx);
  if (wasRefused) throw refused();
  return row;
}
// @endregion bas-03-unlisted-host-secure

// @region bld-01-keyword-oracle-vulnerable
// Keyword check: http.get on any address and only a yes or no back ("Keyword found" / "Keyword not found").
// No destination check, so the yes/no works on internal answers too: a growing prefix such as
// "deploy_token":"a reads a secret from the CI server one character at a time.
async function keywordCheckVulnerable(ctx, params) {
  const url = requireUrl(params.url, 'the page URL');
  const keyword = requireKeyword(params.keyword);
  const r = await probe(url, { timeout: 5000, total: 10000, ctx, maxBytes: 1024 * 1024, headers: HEADERS });
  return { found: isUp(r.status) && r.body.includes(Buffer.from(keyword, 'utf8')) };
}
// @endregion bld-01-keyword-oracle-vulnerable

// @region bld-01-keyword-oracle-secure
// safeFetch refuses the CI server (R2-R4) and a refusal reads exactly like a missing keyword (R8); the job still
// ends as refused.
async function keywordCheckSecure(ctx, params) {
  const url = requireUrl(params.url, 'the page URL');
  const keyword = requireKeyword(params.keyword);
  const [, wasRefused, r] = await safeRow(url, ctx);
  if (wasRefused) throw refused();
  return { found: !!r && isUp(r.status) && r.body.includes(Buffer.from(keyword, 'utf8')) };
}
// @endregion bld-01-keyword-oracle-secure

// @region rest-07-batch-oracle-vulnerable
// POST /api/v2/monitors/check {url, keyword}: up only when the address answers and contains the keyword. No
// destination check; the per-request rate limit is the only brake, and /api/v2/batch counts a batch of fifty as
// one request (web: rest.batch).
async function apiCheckVulnerable(ctx, params) {
  const url = requireUrl(params.url);
  const keyword = typeof params.keyword === 'string' && params.keyword !== '' ? requireKeyword(params.keyword) : '';
  const r = await probe(url, { timeout: 5000, total: 10000, ctx, maxBytes: 1024 * 1024, headers: HEADERS });
  const up = isUp(r.status) && (!keyword || r.body.includes(Buffer.from(keyword, 'utf8')));
  return { status: up ? 'up' : 'down', response_ms: r.elapsed_ms };
}
// @endregion rest-07-batch-oracle-vulnerable

// @region rest-07-batch-oracle-secure
// safeFetch refuses internal destinations (R2-R4) and the answer is the same "down" as a missing keyword (R8);
// the batch endpoint counts every sub-request against the limit (web, secure mode of rest.batch).
async function apiCheckSecure(ctx, params) {
  const url = requireUrl(params.url);
  const keyword = typeof params.keyword === 'string' && params.keyword !== '' ? requireKeyword(params.keyword) : '';
  const started = Date.now();
  const [, wasRefused, r] = await safeRow(url, ctx);
  if (wasRefused) throw refused();
  const up = !!r && isUp(r.status) && (!keyword || r.body.includes(Buffer.from(keyword, 'utf8')));
  return { status: up ? 'up' : 'down', response_ms: Date.now() - started };
}
// @endregion rest-07-batch-oracle-secure

// -- business actions: the company's own CI server, a fixed internal address (configuration, never user input) --
const CI_BASE = { host: 'ci.nexalink.internal', port: 8080 };

function postJson(path, payload, timeout = 8000) {
  return new Promise((resolve) => {
    const body = Buffer.from(JSON.stringify(payload));
    const req = http.request({ ...CI_BASE, path, method: 'POST', agent: false, timeout,
      headers: { 'Content-Type': 'application/json', 'Content-Length': String(body.length), ...HEADERS } }, (res) => {
      const chunks = [];
      res.on('data', (c) => { if (chunks.length < 64) chunks.push(c); });
      res.on('end', () => {
        let data = {};
        try { data = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { data = {}; }
        resolve({ status: res.statusCode, data });
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', () => resolve({ status: 0, data: {} }));
    req.end(body);
  });
}

async function ciConnect(ctx, params) {
  const token = typeof params.token === 'string' ? params.token.trim() : '';
  if (!token || token.length > 200) throw new OpError('Enter the deploy token.', 'invalid');
  const r = await postJson('/api/integrations/connect', { token });
  if (!r.status) throw new OpError('The CI server did not answer. Try again in a moment.', 'unavailable', 502);
  if (r.status !== 200 || r.data.connected !== true) return { connected: false };
  return { connected: true, server: 'ci.nexalink.internal:8080', integration: String(r.data.integration || '') };
}

function register(worker) {
  worker.labOp('monitors.check', 'bas-03-unlisted-host', bulkCheckVulnerable, bulkCheckSecure);
  worker.labOp('monitors.create', 'bas-03-unlisted-host', createMonitorVulnerable, createMonitorSecure);
  worker.labOp('monitors.keyword', 'bld-01-keyword-oracle', keywordCheckVulnerable, keywordCheckSecure);
  worker.labOp('api.monitors.keyword', 'rest-07-batch-oracle', apiCheckVulnerable, apiCheckSecure);
  worker.baselineOp('ci.connect', ciConnect);
}

module.exports = {
  register, urlList, requireKeyword, probeRow, bulkCheckVulnerable, bulkCheckSecure, createMonitorVulnerable,
  createMonitorSecure, keywordCheckVulnerable, keywordCheckSecure, apiCheckVulnerable, apiCheckSecure, ciConnect,
  POLICY_REASONS,
};
