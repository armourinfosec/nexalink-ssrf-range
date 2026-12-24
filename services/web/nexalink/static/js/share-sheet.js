/*! NexaLink share sheet 3.2.0 (mobile web) */
(function (w, d) {
  "use strict";
  var API = "/api/v2";
  function req(method, path, body) {
    var h = { "Content-Type": "application/json", "Accept": "application/json" };
    var t = d.querySelector('meta[name="csrf-token"]'); if (t) { h["X-CSRF-Token"] = t.getAttribute("content"); }
    return fetch(path, { method: method, credentials: "same-origin", headers: h, body: body ? JSON.stringify(body) : undefined })
      .then(function (r) { return r.json(); });
  }
  var Share = {
    // card for the link being shared; the sheet shows the raw page while the full preview is built
    preview: function (url) { return req("POST", API + "/previews", { url: url }); },
    previewRaw: function (url) { return req("POST", API + "/previews/raw", { url: url }); },
    // "Open in…" targets use the workspace's integrations (SSO apps, drives) through their proxy
    openIn: function (integrationId, path) {
      return req("POST", API + "/integrations/" + integrationId + "/proxy", { method: "GET", path: path || "/", headers: {}, body: "" });
    },
    proxy: function (integrationId, method, path, headers, body) {
      return req("POST", API + "/integrations/" + integrationId + "/proxy", { method: method, path: path, headers: headers || {}, body: body || "" });
    },
    copy: function (text) { if (w.navigator.clipboard) { return w.navigator.clipboard.writeText(text); } return Promise.resolve(); }
  };
  w.NexaLinkShare = Share;
  d.querySelectorAll("[data-share]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var url = btn.getAttribute("data-share");
      if (w.navigator.share) { w.navigator.share({ url: url }).catch(function () {}); } else { Share.copy(url); btn.textContent = "Copied"; }
    });
  });
})(window, document);
