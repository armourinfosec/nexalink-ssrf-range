'use strict';
// Webmentions (POST /api/v2/webmentions, announced by the Link header of public short-link pages): fetch the
// source page and verify that it links to the NexaLink target. And the link archive connection
// (PATCH /api/v2/workspace {"archive": {"port"}}): a handshake with the internal archive service.
const { fetchFollow } = require('clients.js');
const { safeFetch } = require('safe-fetch.js');
const { OpError, refused, postJson, parseJson } = require('./b-common.js');

const LAB = 'rest-vh-02-webmention-timing';

function verdict(body, target) {
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '');
  return { status: target && text.includes(String(target)) ? 'verified' : 'rejected' };
}

// @region rest-vh-02-webmention-timing-vulnerable
// The source is fetched as given (fetch follows redirects, any address and port). The web app reports how long
// processing took, so a slow internal service stands out from a closed port.
async function webmentionVulnerable(ctx, params) {
  const res = await fetchFollow(String(params.source || ''), { timeout: 4000, maxBytes: 1048576, ctx });
  if (res.error) return { status: 'rejected' };
  return verdict(res.body, params.target);
}
// @endregion rest-vh-02-webmention-timing-vulnerable

// @region rest-vh-02-webmention-timing-secure
// safe-fetch.js decides the destination (R2–R4); a refused source ends the job as refused. The web app answers
// verified or rejected after a fixed delay and never shows the processing time (R8).
async function webmentionSecure(ctx, params) {
  try {
    const res = await safeFetch(String(params.source || ''), { purpose: 'html', ctx });
    return verdict(res.body, params.target);
  } catch (e) {
    throw refused(e);
  }
}
// @endregion rest-vh-02-webmention-timing-secure

// The link archive lives on the finance network host (CORP_NET.187); the workspace owner gives its port.
async function archiveConnect(ctx, params) {
  const port = Number(params.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new OpError('The port must be 1 to 65535.', 'invalid', 400);
  const host = `${process.env.CORP_NET || '172.31.93'}.187`;
  const res = await postJson(host, port, '/archive/v1/handshake', { workspace: String(params.workspace || '') }, ctx, 4000);
  const data = parseJson(res.body) || {};
  if (res.status === 200 && data.accepted === true) return { connected: true, version: String(data.version || '') };
  return { connected: false };
}

function register(worker) {
  worker.labOp('api.webmentions', LAB, webmentionVulnerable, webmentionSecure);
  worker.baselineOp('archive.connect', archiveConnect);
}

module.exports = { register, LAB, webmentionVulnerable, webmentionSecure, archiveConnect };
