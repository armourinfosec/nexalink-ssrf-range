"use strict";
const http = require("http");

// @region rest-01-vulnerable
function createConnector(endpointUrl) {
  if (/localhost|127\.0\.0\.1/.test(endpointUrl)) { throw new Error("blocked"); }
  return new Promise((resolve) => http.get(endpointUrl, (res) => resolve(res.statusCode)));
}
// @endregion rest-01-vulnerable

// @region rest-01-secure
async function createConnectorSecure(endpointUrl) {
  const res = await safeFetch(endpointUrl, { purpose: "connector" });
  return `${res.status}`;
}
// @endregion rest-01-secure

module.exports = { createConnector, createConnectorSecure };
