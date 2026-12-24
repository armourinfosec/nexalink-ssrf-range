// NexaLink web client
(function () {
  "use strict";
  var token = document.querySelector('meta[name="csrf-token"]');
  window.NexaLink = {
    csrf: token ? token.getAttribute("content") : "",
    api: function (method, path, body) {
      return fetch(path, {
        method: method, credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": window.NexaLink.csrf, "Accept": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body)
      }).then(function (r) { return r.json().then(function (data) { return { status: r.status, data: data }; }); });
    }
  };
  document.querySelectorAll("[data-autosubmit]").forEach(function (el) {
    el.addEventListener("change", function () { if (el.form) { el.form.submit(); } });
  });
  document.querySelectorAll(".toast").forEach(function (t) {
    setTimeout(function () { t.classList.add("hide"); }, 4500);
    setTimeout(function () { t.remove(); }, 5200);
  });
  var toggle = document.getElementById("nav-toggle");
  if (toggle) {
    document.querySelectorAll(".sidenav a").forEach(function (a) { a.addEventListener("click", function () { toggle.checked = false; }); });
  }
})();
