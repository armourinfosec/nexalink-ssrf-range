'use strict';
// GraphQL testConnector(url: URL!): the connector editor's "Test connection" for API clients. It fetches the URL and
// reports the status, the content type, the time taken and the first 2 KB of the answer.
const { fetchFollow } = require('clients.js');
const { safeFetch } = require('safe-fetch.js');
const { OpError, refused, sample } = require('./b-common.js');

const LAB = 'gql-03-scalar-literal';

function report(res, started) {
  return { status: res.status, content_type: String((res.headers || {})['content-type'] || ''),
    latency_ms: Date.now() - started, sample: sample(res.body) };
}

// @region gql-03-scalar-literal-vulnerable
// The URL scalar in the web app has already checked the address (variables go through parse_value), so the
// connection test fetches whatever URL arrives here.
async function testConnectorVulnerable(ctx, params) {
  const started = Date.now();
  const res = await fetchFollow(String(params.url || ''), { timeout: 8000, maxBytes: 262144, ctx });
  if (res.error) throw new OpError('The connection test failed: no answer from that address.', 'unreachable');
  return report(res, started);
}
// @endregion gql-03-scalar-literal-vulnerable

// @region gql-03-scalar-literal-secure
// The destination is decided where the connection is made: safe-fetch.js resolves, classifies and pins the address
// (R1–R7) whichever path the URL took through the GraphQL layer.
async function testConnectorSecure(ctx, params) {
  const started = Date.now();
  try {
    const res = await safeFetch(String(params.url || ''), { purpose: 'generic', ctx });
    return report(res, started);
  } catch (e) {
    throw refused(e);
  }
}
// @endregion gql-03-scalar-literal-secure

function register(worker) {
  worker.labOp('gql.test_connector', LAB, testConnectorVulnerable, testConnectorSecure);
}

module.exports = { register, LAB, testConnectorVulnerable, testConnectorSecure };
