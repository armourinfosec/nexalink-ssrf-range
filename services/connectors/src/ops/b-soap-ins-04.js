'use strict';
// LegacyDirectoryService LookupEndpoint (SOAP, kept for older partner integrations): checks that directory
// endpoints answer. One call may check up to 32 endpoints, in parallel.
const { httpGet } = require('clients.js');
const { safeFetch, FetchRefused } = require('safe-fetch.js');
const { OpError, USER_MESSAGE, pool } = require('./b-common.js');

const LAB = 'soap-ins-04-legacy-directory';
const MAX_ENDPOINTS = 32;
const TIMEOUT_MS = 1500;

function endpointsOf(params) {
  const list = Array.isArray(params.endpoints) ? params.endpoints.map((e) => String(e).trim()).filter(Boolean) : [];
  if (!list.length) throw new OpError('Give an Endpoint to look up.', 'invalid', 400);
  if (list.length > MAX_ENDPOINTS) throw new OpError(`At most ${MAX_ENDPOINTS} endpoints per call.`, 'invalid', 400);
  return list;
}

// @region soap-ins-04-legacy-directory-vulnerable
// No destination check, and the answer is the failure class of the connection: an address with nothing on it
// (Client.Unreachable), a host that refuses the port (Client.ConnectionRefused), a service that accepts and never
// answers (Server.Timeout) or answers something other than HTTP (Server.InvalidResponse).
function faultClass(res) {
  if (res.status) return 'OK';
  const code = String(res.error || '');
  if (code === 'ECONNREFUSED') return 'Client.ConnectionRefused';
  if (code === 'ETIMEDOUT' && res.remoteAddress) return 'Server.Timeout';
  if (['ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'EADDRNOTAVAIL'].includes(code)) return 'Client.Unreachable';
  if (code.startsWith('ERR_INVALID') || code === 'ERR_UNSUPPORTED_PROTOCOL') return 'Client.InvalidEndpoint';
  return 'Server.InvalidResponse';
}

async function lookupVulnerable(ctx, params) {
  const endpoints = endpointsOf(params);
  const results = await pool(endpoints, MAX_ENDPOINTS, async (endpoint) => {
    const res = await httpGet(endpoint, { timeout: TIMEOUT_MS, maxBytes: 16384, ctx });
    return { endpoint, status: faultClass(res) };
  });
  return { results };
}
// @endregion soap-ins-04-legacy-directory-vulnerable

// @region soap-ins-04-legacy-directory-secure
// safe-fetch.js decides every destination (R1–R7). Every failure, refused or not, is the same answer (R8); the
// job ends as refused when a destination was refused.
async function lookupSecure(ctx, params) {
  const endpoints = endpointsOf(params);
  let refusedAny = false;
  const results = await pool(endpoints, MAX_ENDPOINTS, async (endpoint) => {
    try {
      await safeFetch(endpoint, { purpose: 'generic', ctx });
      return { endpoint, status: 'OK' };
    } catch (e) {
      if (!(e instanceof FetchRefused)) throw e;
      refusedAny = true;
      return { endpoint, status: 'Failed' };
    }
  });
  if (refusedAny) throw new OpError(USER_MESSAGE, 'refused', 422, { results });
  return { results };
}
// @endregion soap-ins-04-legacy-directory-secure

function register(worker) {
  worker.labOp('soap.directory.lookup', LAB, lookupVulnerable, lookupSecure);
}

module.exports = { register, LAB, faultClass, lookupVulnerable, lookupSecure };
