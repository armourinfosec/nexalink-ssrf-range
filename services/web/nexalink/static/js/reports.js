// Reports (preview): render an HTML report to PDF
(function () {
  "use strict";
  var form = document.getElementById("report-form");
  var out = document.getElementById("report-result");
  if (!form) { return; }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    out.textContent = "Rendering…";
    window.NexaLink.api("POST", form.getAttribute("data-endpoint"), { title: form.title.value, html: form.html.value })
      .then(function (res) {
        var d = res.data || {};
        if (res.status >= 400) { out.textContent = (d.error && d.error.message) || "Rendering failed."; return; }
        out.textContent = d.status === "ready" ? "Report ready (" + (d.pages || 1) + " pages)." : "Report queued.";
        if (d.download_url) {
          var a = document.createElement("a"); a.href = d.download_url; a.textContent = " Download PDF"; out.appendChild(a);
        }
      })
      .catch(function () { out.textContent = "Rendering failed."; });
  });
})();
