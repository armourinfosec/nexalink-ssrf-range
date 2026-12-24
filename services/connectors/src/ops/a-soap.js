'use strict';
// SOAP back ends: DiagnosticsService (CheckEndpoint, and the old ProbeEndpoint action: soap-03) and
// MonitorService CheckTarget (SOAP 1.1 binding, and the older SOAP 1.2 path: soap-07).
const dns = require('node:dns');
const net = require('node:net');
const { OpError } = require('worker.js');
const { safeFetch } = require('safe-fetch.js');
const { requireUrl, viaPolicy, text, contentType, probe } = require('./a-common.js');

const HEADERS = { 'User-Agent': 'NexaLink-Diagnostics/2.14', Accept: '*/*' };
const BODY = 4096;
const SNIPPET = 2048;

function isUp(status) {
  return status >= 200 && status < 400;
}

// -- DiagnosticsService --------------------------------------------------------------------------------------------
function probeReport(endpoint, status, headers, body, elapsed) {
  return { endpoint, reachable: true, http_status: status, content_type: contentType(headers), response_ms: elapsed,
    body: text(body, BODY) };
}

// @region soap-03-soapaction-diagnostics-vulnerable
// ProbeEndpoint, the operation CheckEndpoint replaced: still selected by its SOAPAction header, and it never had
// a destination check. It reports the status, the content type and the first 4 KB of whatever answered.
async function probeVulnerable(ctx, params) {
  const endpoint = requireUrl(params.endpoint, 'an endpoint URL');
  const r = await probe(endpoint, { timeout: 5000, total: 10000, ctx, maxBytes: 256 * 1024, headers: HEADERS });
  if (!r.status) {
    return { endpoint, reachable: false, http_status: null, content_type: '', response_ms: r.elapsed_ms, body: '',
      error_class: r.error_class };
  }
  return probeReport(endpoint, r.status, r.headers, r.body, r.elapsed_ms);
}
// @endregion soap-03-soapaction-diagnostics-vulnerable

// @region soap-03-soapaction-diagnostics-secure
// The old action goes through safeFetch like the current one: internal and metadata addresses are refused.
async function probeSecure(ctx, params) {
  const endpoint = requireUrl(params.endpoint, 'an endpoint URL');
  const started = Date.now();
  const r = await viaPolicy(() => safeFetch(endpoint, { purpose: 'generic', ctx, headers: HEADERS }));
  return probeReport(endpoint, r.status, r.headers, r.body, Date.now() - started);
}
// @endregion soap-03-soapaction-diagnostics-secure

// CheckEndpoint (the current operation): reachability only, through the destination policy.
async function checkEndpoint(ctx, params) {
  const endpoint = requireUrl(params.endpoint, 'an endpoint URL');
  const started = Date.now();
  const r = await viaPolicy(() => safeFetch(endpoint, { purpose: 'generic', ctx, headers: HEADERS }));
  return { endpoint, reachable: isUp(r.status), http_status: r.status, response_ms: Date.now() - started };
}

// -- MonitorService ------------------------------------------------------------------------------------------------
function monitorRow(target, status, body, elapsed, keyword) {
  const found = !keyword || body.includes(Buffer.from(keyword, 'utf8'));
  return { target, status: isUp(status) && found ? 'up' : 'down', http_status: status || null, response_ms: elapsed,
    keyword_found: keyword ? found : null, snippet: text(body, SNIPPET) };
}

function keywordOf(params) {
  const k = typeof params.keyword === 'string' ? params.keyword : '';
  if (k.length > 200) throw new OpError('Keep the keyword under 200 characters.', 'invalid');
  return k;
}

// @region soap-07-soap12-rebinding-vulnerable
// CheckTarget on the SOAP 1.2 binding runs the monitor's older code path: it resolves the name with dns.lookup(),
// checks that address, and then lets http.get() resolve the name again on its own. A name that answers a public
// address first and 169.254.169.254 next (TTL 0) passes the check and connects to the metadata service.
const PRIVATE = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) {
  PRIVATE.addSubnet(a, p, 'ipv4');
}
for (const [a, p] of [['::', 127], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]]) PRIVATE.addSubnet(a, p, 'ipv6');

function privateAddress(address) {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
  if (mapped) return PRIVATE.check(mapped[1], 'ipv4');
  return PRIVATE.check(address, net.isIPv6(address) ? 'ipv6' : 'ipv4');
}

async function check12Vulnerable(ctx, params) {
  const target = requireUrl(params.target, 'a target URL');
  const keyword = keywordOf(params);
  let u;
  try { u = new URL(target); } catch { throw new OpError('The target is not a valid URL.', 'invalid'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new OpError('Only http and https targets can be checked.', 'invalid');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  let address;
  try {
    ({ address } = await dns.promises.lookup(host));
  } catch {
    return { target, status: 'down', http_status: null, response_ms: 0, keyword_found: keyword ? false : null, snippet: '' };
  }
  if (privateAddress(address)) throw new OpError('That target is on a private network.', 'not_allowed');
  const r = await probe(target, { timeout: 5000, total: 10000, ctx, maxBytes: 256 * 1024, headers: HEADERS });
  return monitorRow(target, r.status, r.body, r.elapsed_ms, keyword);
}
// @endregion soap-07-soap12-rebinding-vulnerable

// @region soap-07-soap12-rebinding-secure
// Both bindings use safeFetch: the name is resolved once, every address is checked, and the connection is pinned
// to the checked address (R2-R4), so a second answer never matters.
async function check12Secure(ctx, params) {
  return checkTarget(ctx, params);
}
// @endregion soap-07-soap12-rebinding-secure

// CheckTarget on the SOAP 1.1 binding (the current path).
async function checkTarget(ctx, params) {
  const target = requireUrl(params.target, 'a target URL');
  const keyword = keywordOf(params);
  const started = Date.now();
  const r = await viaPolicy(() => safeFetch(target, { purpose: 'generic', ctx, headers: HEADERS }));
  return monitorRow(target, r.status, r.body, Date.now() - started, keyword);
}

function register(worker) {
  worker.labOp('soap.diagnostics.probe', 'soap-03-soapaction-diagnostics', probeVulnerable, probeSecure);
  worker.baselineOp('soap.diagnostics.check', checkEndpoint);
  worker.labOp('soap.monitor.check12', 'soap-07-soap12-rebinding', check12Vulnerable, check12Secure);
  worker.baselineOp('soap.monitor.check', checkTarget);
}

module.exports = {
  register, privateAddress, probeVulnerable, probeSecure, checkEndpoint, check12Vulnerable, check12Secure, checkTarget,
};
