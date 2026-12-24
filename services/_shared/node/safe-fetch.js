// safeFetch: the one way NexaLink's secure Node code sends a server-side request (PLAN §5.0, R1–R9; the Python and
// PHP libraries apply the same rules to the same policy, docs/contracts.md §11).
//
// R1  one strict parser of our own over the raw string (userinfo, backslashes, control characters and whitespace,
//     empty or percent-encoded hosts, non-canonical IPv4 literals, trailing dots, schemes and ports outside the
//     policy are refused), cross-checked with WHATWG URL (never url.parse); the request is built from the parts.
// R2  resolve once with dns.promises.lookup(host, {all: true}) and refuse when ANY address is denied.
// R3  classify addresses with net.BlockList after unwrapping IPv4-in-IPv6 forms (mapped, compatible, NAT64, 6to4,
//     Teredo); only IPv4 (or its mapped form) inside allow_networks and outside deny_addresses is allowed.
// R4  http.request connects to the checked address (a lookup that returns only it) and keeps the Host header.
// R5  only http and https reach the wire. R6 redirects by hand, every hop through R1–R5, at most max_redirects,
//     303 (and 301/302 after POST) becomes GET, credentials and custom headers dropped when the origin changes.
// R7  connect and total timeouts, a body cap, content types per purpose. R8 one message: FetchRefused.
// R9  is the caller's: check a stored URL again at every use.
'use strict';
const dns = require('node:dns');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');

const USER_MESSAGE = "We couldn't fetch that URL.";
const REASONS = ['scheme', 'parse', 'userinfo', 'host', 'resolve', 'address', 'port', 'redirect', 'limit', 'type',
  'network', 'status'];
const MAX_URL = 2048;
const USER_AGENT = 'NexaLink/2.14 (+https://nexalink.example/bot)';
const SAFE_HEADERS = new Set(['accept', 'accept-language', 'user-agent', 'content-type']);
const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailers',
  'transfer-encoding', 'upgrade', 'host', 'content-length']);

class FetchRefused extends Error {
  constructor(reason, detail = '') {
    super(USER_MESSAGE);
    this.name = 'FetchRefused';
    this.reason = REASONS.includes(reason) ? reason : 'network';
    this.detail = String(detail || '');
  }

  toString() { return USER_MESSAGE; }
}

// -- addresses -------------------------------------------------------------------------------------------------------
function ipv6Bytes(address) {
  // 16 bytes of an IPv6 address (no zone), or null
  let s = String(address).split('%')[0];
  if (net.isIPv6(s) !== true) return null;
  const lastColon = s.lastIndexOf(':');
  if (s.indexOf('.', lastColon) !== -1) {
    const quad = s.slice(lastColon + 1).split('.').map(Number);
    s = `${s.slice(0, lastColon + 1)}${((quad[0] << 8) | quad[1]).toString(16)}:${((quad[2] << 8) | quad[3]).toString(16)}`;
  }
  const halves = s.split('::');
  let groups;
  if (halves.length === 2) {
    const head = halves[0] ? halves[0].split(':') : [];
    const tail = halves[1] ? halves[1].split(':') : [];
    groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  } else {
    groups = s.split(':');
  }
  if (groups.length !== 8) return null;
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g, 16), i * 2));
  return out;
}

function quad(bytes, offset = 0, invert = false) {
  return [0, 1, 2, 3].map((i) => (invert ? bytes[offset + i] ^ 0xff : bytes[offset + i])).join('.');
}

// The IPv4 address an IPv6 address carries ({version: 4, address, wrapped}), the address itself, or null.
function unwrap(address) {
  const text = String(address || '').split('%')[0];
  if (net.isIPv4(text)) return { version: 4, address: text, wrapped: null };
  const b = ipv6Bytes(text);
  if (!b) return null;
  const zero = (from, to) => b.subarray(from, to).every((x) => x === 0);
  if (zero(0, 10) && b[10] === 0xff && b[11] === 0xff) return { version: 4, address: quad(b, 12), wrapped: 'mapped' };
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && zero(4, 12)) {
    return { version: 4, address: quad(b, 12), wrapped: 'nat64' };
  }
  if (b[0] === 0x20 && b[1] === 0x02) return { version: 4, address: quad(b, 2), wrapped: '6to4' };
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0 && b[3] === 0) {
    return { version: 4, address: quad(b, 12, true), wrapped: 'teredo' };
  }
  if (zero(0, 12) && !(zero(12, 15) && b[15] <= 1)) return { version: 4, address: quad(b, 12), wrapped: 'compatible' };
  return { version: 6, address: text, wrapped: null };
}

// -- the policy ---------------------------------------------------------------------------------------------------
function makePolicy(data, inetNet) {
  const netPrefix = inetNet || process.env.INET_NET || '203.0.113';
  const expand = (v) => String(v).split('${INET_NET}').join(netPrefix);
  const allow = new net.BlockList();
  const deny = new net.BlockList();
  const allowNetworks = (data.allow_networks || []).map(expand);
  const denyAddresses = (data.deny_addresses || []).map(expand);
  for (const cidr of allowNetworks) {
    const [addr, bits] = cidr.split('/');
    if (net.isIPv4(addr)) allow.addSubnet(addr, Number(bits === undefined ? 32 : bits), 'ipv4');
  }
  for (const addr of denyAddresses) if (net.isIPv4(addr)) deny.addAddress(addr, 'ipv4');
  const contentTypes = data.content_types || {};
  return {
    schemes: (data.schemes || ['http', 'https']).map((s) => String(s).toLowerCase()),
    ports: (data.ports || [80, 443, 8080]).map(Number),
    allowNetworks,
    denyAddresses,
    maxRedirects: Number(data.max_redirects ?? 3),
    connectTimeoutS: Number(data.connect_timeout_s ?? 5),
    totalTimeoutS: Number(data.total_timeout_s ?? 10),
    maxBytes: Number(data.max_bytes ?? 2 * 1024 * 1024),
    contentTypes,
    defaultPort: (scheme) => (scheme === 'https' ? 443 : 80),
    allowsAddress(address) {
      const ip = unwrap(address);
      if (!ip || ip.version !== 4) return false;
      if (ip.wrapped && ip.wrapped !== 'mapped') return false;   // NAT64, 6to4, Teredo, compatible: IPv6 routes
      if (deny.check(ip.address, 'ipv4')) return false;
      return allow.check(ip.address, 'ipv4');
    },
    allowsContentType(purpose, contentType) {
      const prefixes = contentTypes[purpose] || [];
      if (!prefixes.length) return true;
      const value = String(contentType || '').split(';')[0].trim().toLowerCase();
      return prefixes.some((p) => value.startsWith(p));
    },
  };
}

const POLICY_CANDIDATES = [process.env.NEXALINK_POLICY, '/opt/nexalink/policy.json',
  path.join(__dirname, '..', 'policy.json')];
let cachedPolicy = null;

function loadPolicy(file, inetNet) {
  if (!file && !inetNet && cachedPolicy) return cachedPolicy;
  for (const candidate of file ? [file] : POLICY_CANDIDATES) {
    if (candidate && fs.existsSync(candidate)) {
      const policy = makePolicy(JSON.parse(fs.readFileSync(candidate, 'utf8')), inetNet);
      if (!file && !inetNet) cachedPolicy = policy;
      return policy;
    }
  }
  throw new Error('destination policy not found (services/_shared/policy.json → /opt/nexalink/policy.json)');
}

// -- R1: one strict parser -----------------------------------------------------------------------------------------
const URL_RE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)(\/[^?#]*)?(?:\?([^#]*))?(?:#.*)?$/s;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const NUMERICISH_RE = /^(?:0x[0-9a-f]*|[0-9]+)$/;

function hostForUrl(host) { return host.includes(':') ? `[${host}]` : host; }

function makeParts(scheme, host, port, pathname, query, isIp, pol) {
  const hostHeader = hostForUrl(host) + (port === pol.defaultPort(scheme) ? '' : `:${port}`);
  return {
    scheme, host, port, path: pathname, query, isIp, hostHeader,
    origin: `${scheme}://${host}:${port}`,
    url: `${scheme}://${hostHeader}${pathname}${query === null ? '' : `?${query}`}`,
  };
}

function parseUrl(url, pol) {
  if (typeof url !== 'string' || !url || url.length > MAX_URL) throw new FetchRefused('parse', 'empty or too long');
  for (const ch of url) {
    const c = ch.codePointAt(0);
    if (c < 0x21 || c === 0x7f || ch === '\\') throw new FetchRefused('parse', 'control character, whitespace or backslash');
    if (c > 0x7e) throw new FetchRefused('parse', 'non-ASCII character');
  }
  const m = URL_RE.exec(url);
  if (!m) {
    const scheme = url.includes(':') ? url.split(':', 1)[0].toLowerCase() : '';
    if (scheme && !pol.schemes.includes(scheme) && /^[a-z][a-z0-9+.-]*$/.test(scheme)) throw new FetchRefused('scheme', scheme);
    throw new FetchRefused('parse', 'not an absolute URL');
  }
  const scheme = m[1].toLowerCase();
  if (!pol.schemes.includes(scheme)) throw new FetchRefused('scheme', scheme);
  const authority = m[2];
  if (authority.includes('@')) throw new FetchRefused('userinfo', 'credentials in the URL');
  let host; let rest; let isIp = false;
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    if (end < 0) throw new FetchRefused('parse', 'unterminated IPv6 literal');
    host = authority.slice(1, end);
    rest = authority.slice(end + 1);
    if (host.includes('%')) throw new FetchRefused('host', 'zone identifier');
    if (net.isIPv6(host) !== true) throw new FetchRefused('host', 'invalid IPv6 literal');
    host = new URL(`http://[${host}]/`).hostname.slice(1, -1);   // canonical (compressed, lower-case) form
    isIp = true;
  } else {
    const colon = authority.indexOf(':');
    host = (colon < 0 ? authority : authority.slice(0, colon)).toLowerCase();
    rest = colon < 0 ? '' : authority.slice(colon);
    if (!host) throw new FetchRefused('host', 'empty host');
    if (host.includes('%')) throw new FetchRefused('host', 'percent-encoded host');
    if (host.endsWith('.')) throw new FetchRefused('host', 'trailing dot');
    const labels = host.split('.');
    if (labels.every((l) => NUMERICISH_RE.test(l)) || NUMERICISH_RE.test(labels[labels.length - 1])) {
      if (labels.length !== 4 || !labels.every((l) => /^(?:0|[1-9][0-9]{0,2})$/.test(l)) || labels.some((l) => Number(l) > 255)) {
        throw new FetchRefused('host', 'non-canonical IPv4 literal');
      }
      isIp = true;
    } else if (!labels.every((l) => LABEL_RE.test(l)) || host.length > 253) {
      throw new FetchRefused('host', 'invalid host name');
    }
  }
  let port;
  if (rest) {
    if (!/^:[1-9][0-9]{0,4}$/.test(rest)) throw new FetchRefused('port', 'invalid port');
    port = Number(rest.slice(1));
  } else {
    port = pol.defaultPort(scheme);
  }
  if (!pol.ports.includes(port) || port <= 0 || port > 65535) throw new FetchRefused('port', String(port));
  const parts = makeParts(scheme, host, port, m[3] || '/', m[4] === undefined ? null : m[4], isIp, pol);
  // cross-check with WHATWG URL: it must see the same scheme, host and port as we do
  let whatwg;
  try { whatwg = new URL(parts.url); } catch { throw new FetchRefused('parse', 'WHATWG URL refused it'); }
  const wport = whatwg.port ? Number(whatwg.port) : pol.defaultPort(scheme);
  if (whatwg.protocol !== `${scheme}:` || whatwg.hostname !== hostForUrl(host) || wport !== port) {
    throw new FetchRefused('parse', 'parsers disagree');
  }
  return parts;
}

// -- R2, R3 ------------------------------------------------------------------------------------------------------------
async function resolve(parts, pol) {
  let addresses;
  if (parts.isIp) {
    addresses = [parts.host];
  } else {
    try {
      const found = await dns.promises.lookup(parts.host, { all: true, family: 0, order: 'verbatim' });
      addresses = [...new Set(found.map((a) => a.address))].sort();
    } catch (e) {
      throw new FetchRefused('resolve', parts.host);
    }
    if (!addresses.length) throw new FetchRefused('resolve', parts.host);
  }
  for (const address of addresses) {
    if (!pol.allowsAddress(address)) throw new FetchRefused('address', address);
  }
  return unwrap(addresses[0]).address;   // an IPv4-mapped answer connects as IPv4
}

async function checkUrl(url, opts = {}) {
  const pol = opts.policy || loadPolicy();
  const parts = parseUrl(url, pol);
  return { parts, ip: await resolve(parts, pol) };
}

// -- R4, R5, R7: one pinned request ---------------------------------------------------------------------------------
function pinnedLookup(ip) {
  return (hostname, options, callback) => {
    const cb = typeof options === 'function' ? options : callback;
    const all = typeof options === 'object' && options && options.all;
    if (all) cb(null, [{ address: ip, family: 4 }]); else cb(null, ip, 4);
  };
}

function oneHop(parts, ip, method, headers, body, pol, deadline) {
  return new Promise((resolvePromise, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) { reject(new FetchRefused('limit', 'total timeout')); return; }
    const sendHeaders = {};
    for (const [k, v] of Object.entries(headers)) if (!HOP_BY_HOP.has(k.toLowerCase())) sendHeaders[k] = v;
    if (!Object.keys(sendHeaders).some((k) => k.toLowerCase() === 'user-agent')) sendHeaders['User-Agent'] = USER_AGENT;
    sendHeaders.Host = parts.hostHeader;
    if (body) sendHeaders['Content-Length'] = String(body.length);
    const mod = parts.scheme === 'https' ? https : http;
    let settled = false;
    const fail = (err) => { if (!settled) { settled = true; clearTimeout(totalTimer); clearTimeout(connectTimer); reject(err); } };
    const req = mod.request({
      method,
      hostname: parts.isIp ? ip : parts.host,
      port: parts.port,
      path: parts.path + (parts.query === null ? '' : `?${parts.query}`),
      headers: sendHeaders,
      lookup: pinnedLookup(ip),               // the only address this request can reach
      family: 4,
      agent: false,                           // no pooled socket from another request
      servername: parts.isIp ? undefined : parts.host,
      autoSelectFamily: false,
      insecureHTTPParser: false,
    });
    const state = { timedOut: false };
    const totalTimer = setTimeout(() => { state.timedOut = true; req.destroy(new FetchRefused('limit', 'total timeout')); },
      remaining);
    const connectTimer = setTimeout(() => req.destroy(new FetchRefused('limit', 'connect timeout')),
      Math.min(remaining, pol.connectTimeoutS * 1000));
    let connected = '';
    req.on('socket', (sock) => {
      sock.once('connect', () => { clearTimeout(connectTimer); connected = sock.remoteAddress || ''; });
    });
    req.on('response', (res) => {
      clearTimeout(connectTimer);
      if (res.socket && res.socket.remoteAddress) connected = res.socket.remoteAddress;
      resolvePromise({ req, res, state, connected: connected.replace(/^::ffff:/, ''),
        finish: () => { settled = true; clearTimeout(totalTimer); } });
    });
    req.on('error', (e) => fail(e instanceof FetchRefused ? e : new FetchRefused('network', e.code || e.message)));
    req.end(body || undefined);
  });
}

function readBody(hop, pol) {
  return new Promise((resolvePromise, reject) => {
    const chunks = []; let size = 0; let done = false;
    const end = (err, value) => {
      if (done) return;
      done = true;
      hop.finish();
      if (err && hop.state.timedOut) reject(new FetchRefused('limit', 'total timeout'));
      else if (err) reject(err);
      else resolvePromise(value);
    };
    hop.res.on('data', (chunk) => {
      size += chunk.length;
      if (size > pol.maxBytes) { hop.req.destroy(); end(new FetchRefused('limit', 'body too large')); return; }
      chunks.push(chunk);
    });
    hop.res.on('end', () => end(null, Buffer.concat(chunks)));
    hop.res.on('error', (e) => end(e instanceof FetchRefused ? e : new FetchRefused('network', e.code || e.message)));
    hop.res.on('close', () => { if (!hop.res.complete) end(new FetchRefused('network', 'connection closed early')); });
    hop.req.on('error', (e) => end(e instanceof FetchRefused ? e : new FetchRefused('network', e.code || e.message)));
  });
}

function joinLocation(parts, location) {
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(location)) return location;               // absolute: parsed as it is
  if (location.startsWith('//')) return `${parts.scheme}:${location}`;           // scheme-relative: raw authority
  if (/[\x00-\x20\x7f-\uffff\\]/.test(location)) throw new FetchRefused('parse', 'unsafe relative Location');
  return new URL(location, parts.url).href;                                     // path-relative: same host
}

function record(ctx, fields) {
  if (ctx && typeof ctx.record === 'function') ctx.record(fields);
}

// safeFetch(url, {method, headers, body, purpose, policy, followRedirects, ctx}) →
//   {status, headers, body: Buffer, url, redirects, connected}; throws FetchRefused.
async function safeFetch(url, opts = {}) {
  const pol = opts.policy || loadPolicy();
  const ctx = opts.ctx || null;
  const purpose = opts.purpose || 'generic';
  const follow = opts.followRedirects !== false;
  let method = String(opts.method || 'GET').toUpperCase();
  let current = url;
  try {
    if (!/^[A-Z]{3,10}$/.test(method)) throw new FetchRefused('parse', 'method');
    let headers = {};
    for (const [k, v] of Object.entries(opts.headers || {})) {
      if (/[\r\n]/.test(`${k}${v}`)) throw new FetchRefused('parse', 'CR/LF in a header');
      headers[String(k)] = String(v);
    }
    let body = opts.body === undefined || opts.body === null ? null
      : (Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(String(opts.body)));
    const deadline = Date.now() + pol.totalTimeoutS * 1000;
    const redirects = [];
    let origin = null;
    for (;;) {
      const parts = parseUrl(current, pol);                             // R1
      const ip = await resolve(parts, pol);                             // R2, R3
      if (origin !== null && parts.origin !== origin) {                 // R6: a new origin gets no credentials
        headers = Object.fromEntries(Object.entries(headers).filter(([k]) => SAFE_HEADERS.has(k.toLowerCase())));
      }
      origin = parts.origin;
      const hop = await oneHop(parts, ip, method, headers, body, pol, deadline);   // R4, R5
      record(ctx, { client: 'safe_fetch', url: parts.url.slice(0, 512), host: parts.host, port: parts.port,
        connected: hop.connected || ip, connected_port: parts.port, status: hop.res.statusCode });
      const status = hop.res.statusCode;
      const location = hop.res.headers.location;
      if (follow && [301, 302, 303, 307, 308].includes(status) && location) {
        hop.finish(); hop.res.resume(); hop.req.destroy();
        if (redirects.length >= pol.maxRedirects) throw new FetchRefused('redirect', 'too many redirects');
        const next = joinLocation(parts, location);
        redirects.push(next);
        if (status === 303 || ([301, 302].includes(status) && method === 'POST')) {
          if (method !== 'HEAD') {
            method = 'GET'; body = null;
            headers = Object.fromEntries(Object.entries(headers).filter(([k]) => k.toLowerCase() !== 'content-type'));
          }
        }
        current = next;
        continue;
      }
      const data = await readBody(hop, pol);                            // R7
      const result = { status, headers: hop.res.headers, body: data, url: parts.url, redirects,
        connected: hop.connected || ip };
      if (status >= 200 && status < 300 && !pol.allowsContentType(purpose, hop.res.headers['content-type'])) {
        throw new FetchRefused('type', hop.res.headers['content-type'] || '');
      }
      return result;
    }
  } catch (e) {
    const err = e instanceof FetchRefused ? e : new FetchRefused('network', e && e.message);
    record(ctx, { client: 'safe_fetch', url: String(current).slice(0, 512), connected: null,
      error: `refused:${err.reason}`, refused: err.reason, detail: err.detail.slice(0, 200) });
    throw err;
  }
}

module.exports = {
  USER_MESSAGE, REASONS, FetchRefused, safeFetch, checkUrl, loadPolicy, makePolicy,
  _internal: { parseUrl, resolve, unwrap, ipv6Bytes, joinLocation },
};
