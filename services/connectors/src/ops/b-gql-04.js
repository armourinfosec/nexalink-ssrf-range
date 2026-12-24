'use strict';
// GraphQL reachable(url:) and createMonitor(input:). The web app collects every reachable(...) field of a request
// (aliases included) and sends them here as one batch, checked in parallel; createMonitor runs the first check of a
// new uptime monitor.
const { httpGet } = require('clients.js');
const { safeFetch, FetchRefused } = require('safe-fetch.js');
const { OpError, USER_MESSAGE, pool, refused } = require('./b-common.js');

const LAB = 'gql-04-alias-scan';
const MAX_URLS = 1000;
const PARALLEL = 50;

function urlsOf(params) {
  const urls = Array.isArray(params.urls) ? params.urls.map(String) : [];
  if (!urls.length) throw new OpError('Give at least one URL to check.', 'invalid', 400);
  if (urls.length > MAX_URLS) throw new OpError(`At most ${MAX_URLS} URLs per request.`, 'invalid', 400);
  return urls;
}

function monitorResult(status, started, errorClass = '') {
  const up = status >= 200 && status < 400;
  return { status: up ? 'up' : 'down', http_status: status || null, response_ms: up ? Date.now() - started : null,
    error_class: up ? '' : (errorClass || 'invalid_response') };
}

// @region gql-04-alias-scan-vulnerable
// No destination check: a URL is reachable when anything answers it over HTTP. The web app limits how many
// requests an account sends per minute, however many reachable(...) fields one request holds.
async function reachableVulnerable(ctx, params) {
  const urls = urlsOf(params);
  const results = await pool(urls, PARALLEL, async (url) => {
    const res = await httpGet(url, { timeout: 2000, maxBytes: 4096, ctx });
    return { url, reachable: res.status > 0 };
  });
  return { results };
}

async function createMonitorVulnerable(ctx, params) {
  const started = Date.now();
  const res = await httpGet(String(params.url || ''), { timeout: 5000, maxBytes: 65536, ctx });
  const errorClass = { ECONNREFUSED: 'refused', ETIMEDOUT: 'timed_out', EHOSTUNREACH: 'unreachable',
    ENOTFOUND: 'unreachable' }[res.error] || (res.error ? 'invalid_response' : '');
  return monitorResult(res.status, started, errorClass);
}
// @endregion gql-04-alias-scan-vulnerable

// @region gql-04-alias-scan-secure
// Every check goes through safe-fetch.js (R2–R4: resolved, classified, pinned). A refused destination is simply
// "not reachable" (R8: no reason, no timing); the job still ends as refused so the refusal is on record. The web
// app counts each reachable(...) field against the account's limit, so aliases buy nothing.
async function reachableSecure(ctx, params) {
  const urls = urlsOf(params);
  let refusedAny = false;
  const results = await pool(urls, PARALLEL, async (url) => {
    try {
      await safeFetch(url, { purpose: 'generic', ctx });
      return { url, reachable: true };
    } catch (e) {
      if (!(e instanceof FetchRefused)) throw e;
      refusedAny = true;
      return { url, reachable: false };
    }
  });
  if (refusedAny) throw new OpError(USER_MESSAGE, 'refused', 422, { results });
  return { results };
}

async function createMonitorSecure(ctx, params) {
  const started = Date.now();
  try {
    const res = await safeFetch(String(params.url || ''), { purpose: 'generic', ctx });
    return monitorResult(res.status, started);
  } catch (e) {
    throw refused(e);
  }
}
// @endregion gql-04-alias-scan-secure

function register(worker) {
  worker.labOp('gql.reachable', LAB, reachableVulnerable, reachableSecure);
  worker.labOp('gql.create_monitor', LAB, createMonitorVulnerable, createMonitorSecure);
}

module.exports = { register, LAB, reachableVulnerable, reachableSecure, createMonitorVulnerable, createMonitorSecure };
