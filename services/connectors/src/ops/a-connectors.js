'use strict';
// JSON API connectors and OAuth apps: Import schema from URL (bas-02), Test connection (flt-02) and
// Discover provider (red-02).
const legacyUrl = require('node:url');
const { OpError } = require('worker.js');
const { fetchFollow } = require('clients.js');
const { safeFetch, checkUrl, FetchRefused } = require('safe-fetch.js');
const { refused, requireUrl, viaPolicy, text, contentType, errorClass, probe } = require('./a-common.js');

const EXCERPT = 2048;

function jsonType(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (Number.isInteger(v)) return 'integer';
  return typeof v === 'number' ? 'number' : typeof v;
}

function schemaType(p) {
  if (!p || typeof p !== 'object') return 'any';
  if (Array.isArray(p.type)) return p.type.join(' | ');
  if (typeof p.type === 'string') return p.type + (p.format ? ` (${p.format})` : '');
  if (p.$ref) return 'reference';
  return 'any';
}

// A JSON Schema (its properties) or a sample record (its keys); null when the document is neither.
function readSchema(body) {
  let doc;
  try { doc = JSON.parse(Buffer.from(body).toString('utf8')); } catch { return null; }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
  const props = doc.properties && typeof doc.properties === 'object' && !Array.isArray(doc.properties) ? doc.properties : null;
  const required = new Set(Array.isArray(doc.required) ? doc.required.map(String) : []);
  const fields = props
    ? Object.entries(props).map(([name, p]) => ({ name, type: schemaType(p), required: required.has(name) }))
    : Object.entries(doc).map(([name, v]) => ({ name, type: jsonType(v), required: false }));
  if (!fields.length) return null;
  return { title: String(doc.title || doc.$id || '').slice(0, 120), kind: props ? 'schema' : 'sample', fields: fields.slice(0, 100) };
}

function schemaResult(url, status, headers, body) {
  const schema = status >= 200 && status < 300 ? readSchema(body) : null;
  if (schema) return { imported: true, source: url, http_status: status, ...schema };
  return { imported: false, source: url, http_status: status, content_type: contentType(headers), excerpt: text(body, EXCERPT) };
}

// @region bas-02-connector-ops-console-vulnerable
// Import schema from URL: the URL goes straight to fetch(), redirects followed, no destination check. Whatever
// answers is shown: a schema's fields, or "Invalid schema" with the first 2 KB of the answer.
async function schemaImportVulnerable(ctx, params) {
  const url = requireUrl(params.schema_url, 'the schema URL');
  const r = await fetchFollow(url, { timeout: 10000, ctx, headers: { Accept: 'application/schema+json, application/json' } });
  if (r.error) throw new OpError(`We couldn't load the schema (${errorClass(r.error).replace('_', ' ') || 'error'}).`, 'fetch_failed');
  return schemaResult(url, r.status, r.headers, r.body);
}
// @endregion bas-02-connector-ops-console-vulnerable

// @region bas-02-connector-ops-console-secure
// The same import through safeFetch: one strict parse, every resolved address checked and pinned, redirects
// checked hop by hop, JSON content types only. The Ops Console's address never gets a packet.
async function schemaImportSecure(ctx, params) {
  const url = requireUrl(params.schema_url, 'the schema URL');
  const r = await viaPolicy(() => safeFetch(url, { purpose: 'json', ctx,
    headers: { Accept: 'application/schema+json, application/json' } }));
  return schemaResult(url, r.status, r.headers, r.body);
}
// @endregion bas-02-connector-ops-console-secure

function connectionResult(url, status, headers, body, elapsed) {
  return { reachable: true, url, http_status: status, content_type: contentType(headers), response_ms: elapsed,
    preview: text(body, EXCERPT) };
}

// @region flt-02-numeric-ipv4-vulnerable
// Test connection: a legacy check reads the host with url.parse(). A dotted quad is checked against the private
// ranges; anything else is treated as a name and only localhost, *.internal and single-label names are refused.
// http.get() then parses the same string with WHATWG URL, which turns 2852039166, 0xa9fea9fe,
// 0251.0376.0251.0376 or 169.254.43518 into 169.254.169.254: the check and the client disagree.
const DOTTED_QUAD = /^\d{1,3}(\.\d{1,3}){3}$/;

function privateQuad(host) {
  const [a, b] = host.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function legacyHostCheck(raw) {
  const host = String(legacyUrl.parse(raw).hostname || '').toLowerCase();
  if (!host) return 'Enter a full URL, such as https://api.example.com/.';
  if (DOTTED_QUAD.test(host)) return privateQuad(host) ? 'Connectors cannot call private network addresses.' : null;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.internal.')
      || /^[a-z][a-z0-9-]*$/.test(host)) {
    return 'Connectors cannot call internal host names.';
  }
  return null;
}

async function connectionTestVulnerable(ctx, params) {
  const url = requireUrl(params.base_url, 'the base URL');
  const problem = legacyHostCheck(url);
  if (problem) throw new OpError(problem, 'not_allowed');
  const r = await probe(url, { timeout: 5000, total: 10000, ctx, maxBytes: 256 * 1024,
    headers: { Accept: 'application/json', 'User-Agent': 'NexaLink-Connectors/2.14' } });
  if (!r.status) {
    throw new OpError(`The connection failed (${(r.error_class || 'error').replace('_', ' ')}).`, 'connect_failed', 422,
      { error_class: r.error_class });
  }
  return connectionResult(url, r.status, r.headers, r.body, r.elapsed_ms);
}
// @endregion flt-02-numeric-ipv4-vulnerable

// @region flt-02-numeric-ipv4-secure
// The same test through safeFetch: R1 parses the string once with a strict parser cross-checked against WHATWG URL,
// so every numeric form is canonicalised to the dotted quad before R2-R4 classify the address it connects to.
async function connectionTestSecure(ctx, params) {
  const url = requireUrl(params.base_url, 'the base URL');
  const started = Date.now();
  const r = await viaPolicy(() => safeFetch(url, { purpose: 'generic', ctx,
    headers: { Accept: 'application/json', 'User-Agent': 'NexaLink-Connectors/2.14' } }));
  return connectionResult(url, r.status, r.headers, r.body, Date.now() - started);
}
// @endregion flt-02-numeric-ipv4-secure

function discoveryUrl(issuer) {
  return issuer.replace(/\/+$/, '') + '/.well-known/openid-configuration';
}

function providerResult(issuer, url, status, headers, body) {
  let doc = null;
  try { doc = JSON.parse(Buffer.from(body).toString('utf8')); } catch { doc = null; }
  const valid = status >= 200 && status < 300 && doc && typeof doc === 'object' && !Array.isArray(doc)
    && typeof doc.issuer === 'string' && typeof doc.authorization_endpoint === 'string';
  if (!valid) {
    return { valid: false, issuer, discovery_url: url, http_status: status, content_type: contentType(headers),
      excerpt: text(body, EXCERPT) };
  }
  const pick = (k) => (typeof doc[k] === 'string' ? doc[k] : '');
  const list = (k) => (Array.isArray(doc[k]) ? doc[k].map(String).slice(0, 20) : []);
  return { valid: true, issuer, discovery_url: url, provider: { issuer: pick('issuer'),
    authorization_endpoint: pick('authorization_endpoint'), token_endpoint: pick('token_endpoint'),
    userinfo_endpoint: pick('userinfo_endpoint'), jwks_uri: pick('jwks_uri'), scopes: list('scopes_supported'),
    response_types: list('response_types_supported'), auth_methods: list('token_endpoint_auth_methods_supported') } };
}

// @region red-02-redirect-after-check-vulnerable
// Discover provider: the discovery URL is checked properly (strict parse, resolved, every address classified),
// then handed to fetch() with redirect: 'follow'. The check covers the first hop only: a provider that answers
// 302 Location: http://config.nexalink.internal/... is followed without another look.
async function discoverVulnerable(ctx, params) {
  const issuer = requireUrl(params.issuer_url, 'the issuer URL');
  const url = discoveryUrl(issuer);
  try {
    await checkUrl(url);
  } catch (e) {
    if (e instanceof FetchRefused) throw refused();
    throw e;
  }
  const r = await fetchFollow(url, { timeout: 10000, ctx, headers: { Accept: 'application/json' } });
  if (r.error) throw new OpError(`We couldn't reach the provider (${errorClass(r.error).replace('_', ' ') || 'error'}).`, 'fetch_failed');
  return providerResult(issuer, url, r.status, r.headers, r.body);
}
// @endregion red-02-redirect-after-check-vulnerable

// @region red-02-redirect-after-check-secure
// The same discovery through safeFetch, which follows redirects itself (R6): every Location goes through R1-R5
// again, so the hop to the config service is refused.
async function discoverSecure(ctx, params) {
  const issuer = requireUrl(params.issuer_url, 'the issuer URL');
  const url = discoveryUrl(issuer);
  const r = await viaPolicy(() => safeFetch(url, { purpose: 'json', ctx, headers: { Accept: 'application/json' } }));
  return providerResult(issuer, url, r.status, r.headers, r.body);
}
// @endregion red-02-redirect-after-check-secure

function register(worker) {
  worker.labOp('connectors.schema_import', 'bas-02-connector-ops-console', schemaImportVulnerable, schemaImportSecure);
  worker.labOp('connectors.test', 'flt-02-numeric-ipv4', connectionTestVulnerable, connectionTestSecure);
  worker.labOp('connectors.oauth_discover', 'red-02-redirect-after-check', discoverVulnerable, discoverSecure);
}

module.exports = {
  register, readSchema, legacyHostCheck, privateQuad, discoveryUrl, providerResult,
  schemaImportVulnerable, schemaImportSecure, connectionTestVulnerable, connectionTestSecure,
  discoverVulnerable, discoverSecure,
};
