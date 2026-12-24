// Monitors: quick checks from the monitor list, and the bulk check form
(function () {
  "use strict";
  var CHECK = "/api/v2/monitors/check";

  // ---- quick check from the monitor list ------------------------------------------------------------------------
  // verbose=1 adds keyword_found and timing details for the inline result
  function quickCheck(url, keyword) {
    var body = { url: url };
    if (keyword) { body.keyword = keyword; }
    return window.NexaLink.api("POST", CHECK + "?verbose=1", body);
  }
  // ---- end of the quick check ------------------------------------------------------------------------------------

  function describe(d) {
    if (!d.status) { return (d.error && d.error.message) || "Check failed"; }
    return d.status + (d.response_ms ? " · " + d.response_ms + " ms" : "") +
      (d.keyword_found === undefined ? "" : (d.keyword_found ? " · keyword found" : " · keyword missing"));
  }

  document.querySelectorAll("[data-quick-check]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var out = document.getElementById(btn.getAttribute("data-target"));
      btn.disabled = true;
      quickCheck(btn.getAttribute("data-url"), btn.getAttribute("data-keyword")).then(function (res) {
        if (out) { out.textContent = describe(res.data || {}); }
      }).finally(function () { btn.disabled = false; });
    });
  });

  // Bulk check: keep the addresses in the box after the page comes back with the results
  var bulk = document.getElementById("bulk-check");
  if (bulk && window.sessionStorage) {
    var box = bulk.querySelector("textarea[name=urls]");
    if (box && !box.value && document.getElementById("bulk-results")) {
      box.value = window.sessionStorage.getItem("nexalink.bulkCheck") || "";
    }
    bulk.addEventListener("submit", function () {
      if (box) { window.sessionStorage.setItem("nexalink.bulkCheck", box.value); }
    });
  }

  window.NexaLinkMonitors = { quickCheck: quickCheck };
})();
