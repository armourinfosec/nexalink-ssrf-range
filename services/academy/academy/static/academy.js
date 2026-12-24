/* SSRF Range academy: progressive enhancements (no inline scripts; CSP script-src 'self').
   Markup built here uses classes only: every colour comes from the stylesheet's tokens. */
(function () {
  "use strict";

  // Progress bars: the width comes from data-pct (inline style attributes are blocked by the CSP).
  document.querySelectorAll("[data-pct]").forEach(function (el) {
    var pct = parseFloat(el.getAttribute("data-pct")) || 0;
    el.style.width = Math.max(0, Math.min(100, pct)) + "%";
  });

  // Confirmation prompts on destructive buttons.
  document.querySelectorAll("[data-confirm]").forEach(function (el) {
    el.addEventListener("click", function (ev) {
      if (!window.confirm(el.getAttribute("data-confirm"))) { ev.preventDefault(); }
    });
  });

  // ---------------------------------------------------------------- Labs page: filter without reloading.
  var form = document.getElementById("lab-filters");
  var grid = document.getElementById("lab-grid");
  if (form && grid) {
    var cards = Array.prototype.slice.call(grid.querySelectorAll(".lab-card"));
    var chips = Array.prototype.slice.call(form.querySelectorAll(".chip"));
    var selects = {
      difficulty: document.getElementById("f-difficulty"),
      status: document.getElementById("f-status"),
      api: document.getElementById("f-api"),
      engine: document.getElementById("f-engine")
    };
    var search = document.getElementById("f-search");
    var empty = document.getElementById("lab-empty");
    var category = (chips.filter(function (c) { return c.classList.contains("on"); })[0] || {}).value || "";

    // A filtered GET rendered only the matching labs; further changes then go through the server once.
    var params = new URLSearchParams(window.location.search);
    var serverFiltered = ["category", "difficulty", "status", "api", "engine", "q"].some(function (k) { return params.get(k); });

    var apply = function () {
      var q = (search.value || "").trim().toLowerCase();
      var shown = 0;
      cards.forEach(function (card) {
        var ok = (!category || card.getAttribute("data-category") === category) &&
          Object.keys(selects).every(function (key) {
            var el = selects[key];
            return !el || !el.value || card.getAttribute("data-" + key) === el.value;
          }) &&
          (!q || (card.getAttribute("data-search") || "").indexOf(q) !== -1);
        card.classList.toggle("hidden", !ok);
        if (ok) { shown += 1; }
      });
      if (empty) { empty.classList.toggle("hidden", shown !== 0); }
      var next = new URLSearchParams();
      if (category) { next.set("category", category); }
      Object.keys(selects).forEach(function (key) {
        if (selects[key] && selects[key].value) { next.set(key, selects[key].value); }
      });
      if (q) { next.set("q", q); }
      var qs = next.toString();
      window.history.replaceState(null, "", window.location.pathname + (qs ? "?" + qs : ""));
    };

    chips.forEach(function (chip) {
      chip.addEventListener("click", function (ev) {
        if (serverFiltered) { return; }
        ev.preventDefault();
        category = chip.value || "";
        chips.forEach(function (c) { c.classList.toggle("on", c === chip); });
        apply();
      });
    });
    Object.keys(selects).forEach(function (key) {
      var el = selects[key];
      if (!el) { return; }
      el.addEventListener("change", function () { if (serverFiltered) { form.submit(); } else { apply(); } });
    });
    search.addEventListener("input", function () { if (!serverFiltered) { apply(); } });
    form.addEventListener("submit", function (ev) { if (!serverFiltered) { ev.preventDefault(); apply(); } });
  }

  // ---------------------------------------------------------------- Lab page: live completion status.
  var panel = document.getElementById("status");
  if (!panel || !panel.getAttribute("data-status-url")) { return; }
  var url = panel.getAttribute("data-status-url");

  function byId(id) { return document.getElementById(id); }
  function setText(id, value) { var el = byId(id); if (el) { el.textContent = value; } }
  function when(value) {
    return value ? String(value).replace("T", " ").replace("+00:00", " UTC").replace("Z", " UTC") : "—";
  }
  function cap(value) { return value ? value.charAt(0).toUpperCase() + value.slice(1) : "—"; }
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function renderResult(result) {
    var box = byId("check-result");
    if (!box || !result) { return; }
    box.className = "result " + result.kind;
    box.textContent = "";
    box.appendChild(el("span", "result-title", result.title));
    box.appendChild(document.createTextNode(result.body || ""));
    var log = byId("check-log");
    if (log) {
      log.textContent = result.log || "";
      log.classList.toggle("hidden", !result.log);
    }
  }

  function renderActivity(rows) {
    var body = byId("activity-body");
    if (!body) { return; }
    body.textContent = "";
    (rows || []).forEach(function (a) {
      var tr = el("tr");
      tr.appendChild(el("td", "num", a.time));
      var op = el("td");
      op.appendChild(el("code", "", a.op));
      if (a.summary) { op.appendChild(el("span", "small muted", a.summary)); }
      tr.appendChild(op);
      var mode = el("td", "hide-sm");
      mode.appendChild(el("span", "mode-" + a.mode, a.mode));
      tr.appendChild(mode);
      var outcome = el("td");
      outcome.appendChild(el("span", "outcome-" + a.outcome, a.outcome));
      tr.appendChild(outcome);
      body.appendChild(tr);
    });
    var none = byId("activity-empty");
    if (none) { none.classList.toggle("hidden", (rows || []).length > 0); }
  }

  function render(data) {
    var badge = byId("progress-badge");
    if (badge && data.progress_status) {
      badge.className = "badge b-" + data.progress_status;
      badge.textContent = data.progress_label || data.progress_status;
    }
    if (data.solved_at) {
      var solvedAt = byId("solved-at");
      if (solvedAt) { solvedAt.textContent = "Solved " + String(data.solved_at).slice(0, 10); solvedAt.classList.remove("hidden"); }
    }
    setText("env-state", data.state_line || "");
    renderResult(data.result);
    renderActivity(data.activity);
    setText("lab-mode", cap(data.mode));
    var seen = data.observations === null || data.observations === undefined ? "—" : String(data.observations);
    setText("lab-ops", seen + (data.blocked ? " (" + data.blocked + " blocked)" : ""));
    setText("lab-reset", when(data.last_reset_at));
  }

  function poll() {
    if (document.hidden) { return; }
    fetch(url, { headers: { "Accept": "application/json" }, cache: "no-store", credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) { if (data) { render(data); } })
      .catch(function () { /* transient; the next tick retries */ });
  }
  setInterval(poll, 3000);
  document.addEventListener("visibilitychange", poll);
})();
