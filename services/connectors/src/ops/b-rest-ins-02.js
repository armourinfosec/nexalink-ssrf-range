'use strict';
// The monitor list's quick check (POST /api/v2/monitors/check, with ?verbose=1 from the monitors page script) and
// release approvals for the CI integration (POST /api/v2/integrations/ci/approvals).
const dns = require('node:dns');
const net = require('node:net');
const { httpGet } = require('clients.js');
const { safeFetch } = require('safe-fetch.js');
const { OpError, policy, refused, postJson, parseJson } = require('./b-common.js');

const LAB = 'rest-ins-02-monitor-release';
const CI_HOST = 'ci.nexalink.internal';
const CI_PORT = 8080;

function checkResult(res, started, keyword) {
  const up = res.status >= 200 && res.status < 400;
  const out = { status: up ? 'up' : 'down', http_status: res.status || null, response_ms: Date.now() - started };
  if (keyword) out.keyword_found = up && res.body.toString('utf8').includes(keyword);
  return out;
}

// @region rest-ins-02-monitor-release-vulnerable
// The destination is checked with dns.lookup, then http.get is given the URL and looks the name up again: the
// address that was checked is not the address that is used.
async function quickCheckVulnerable(ctx, params) {
  const url = String(params.url || '');
  const keyword = String(params.keyword || '');
  const pol = policy();
  let parsed;
  try { parsed = new URL(url); } catch (_) { throw new OpError('Enter a full http:// or https:// address.', 'invalid', 400); }
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new OpError('Enter a full http:// or https:// address.', 'invalid', 400);
  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  if (!pol.ports.includes(port)) throw new OpError('Monitors check ports 80, 443 and 8080.', 'denied');
  let address = parsed.hostname;
  if (!net.isIP(address)) {
    try { ({ address } = await dns.promises.lookup(parsed.hostname)); } catch (_) {
      throw new OpError('That address can\'t be monitored.', 'denied');
    }
  }
  if (!pol.allowsAddress(address)) throw new OpError('That address can\'t be monitored.', 'denied');
  const started = Date.now();
  const res = await httpGet(url, { timeout: 5000, maxBytes: 1048576, ctx });
  return checkResult(res, started, keyword);
}
// @endregion rest-ins-02-monitor-release-vulnerable

// @region rest-ins-02-monitor-release-secure
// safe-fetch.js resolves once, checks every address and connects to the checked one (R2–R4): a second lookup never
// happens. A refused destination ends as refused with no keyword answer (R8).
async function quickCheckSecure(ctx, params) {
  const keyword = String(params.keyword || '');
  const started = Date.now();
  try {
    const res = await safeFetch(String(params.url || ''), { purpose: 'generic', ctx });
    return checkResult(res, started, keyword);
  } catch (e) {
    throw refused(e);
  }
}
// @endregion rest-ins-02-monitor-release-secure

// A release approval: the key unlocks a pending release (its approval key) or approves one (a release token).
// Business action to NexaLink's own CI server, the same in both builds.
async function releaseApprove(ctx, params) {
  const release = String(params.release || '').trim();
  const key = String(params.key || '').trim();
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(release)) throw new OpError('Choose the release to approve.', 'invalid', 400);
  if (!key || key.length > 128) throw new OpError('Enter the approval key.', 'invalid', 400);
  const unlock = await postJson(CI_HOST, CI_PORT, `/api/releases/${release}/unlock`, { key }, ctx);
  const unlocked = parseJson(unlock.body) || {};
  if (unlock.status === 200 && unlocked.unlocked === true) {
    return { release, unlocked: true, unlock_code: String(unlocked.unlock_code || '') };
  }
  if (!unlock.status) throw new OpError('The CI server is not answering. Try again later.', 'unavailable', 503);
  const approval = await postJson(CI_HOST, CI_PORT, '/api/approvals', { release, key }, ctx);
  const approved = parseJson(approval.body) || {};
  if (approval.status === 200 && approved.approved === true) {
    return { release, approved: true, approved_at: String(approved.approved_at || '') };
  }
  if (unlock.status === 404) throw new OpError('There is no pending release with that id.', 'rejected', 404);
  throw new OpError('The CI server did not accept that key.', 'rejected', 403);
}

function register(worker) {
  worker.labOp('api.monitors.check_verbose', LAB, quickCheckVulnerable, quickCheckSecure);
  worker.labOp('api.ci.release_approve', LAB, releaseApprove, releaseApprove);
}

module.exports = { register, LAB, quickCheckVulnerable, quickCheckSecure, releaseApprove };
