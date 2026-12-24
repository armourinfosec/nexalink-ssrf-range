/* Solve notification, shared by every lab. Copy this file unchanged; templates/solve-notification.md says how.

   Load it as a plain same-origin script:
     target app (added by the gateway):  <script src="/__solve/notify.js" data-surface="app" defer></script>
     academy (every page, in <head>):     <script src="/__solve/notify.js" data-surface="academy" [data-lab="<id>"] defer></script>

   It hears about solves from /__solve/events, through notify-worker.js so that all tabs of an origin share one
   connection, and shows a toast and a banner when a lab is solved. In the app it also shows the
   "Solve messages On | Off" pill, on the app's first launch in this browser only and until the learner picks
   On or Off in it; in the academy it drives every [data-solve-switch] and [data-solve-desktop]
   control already on the page, changes the tab title while a solve is unseen, and raises a desktop
   notification when the learner allowed it. What it draws lives in two shadow roots (the banner at the top of
   the page, the toasts and pill at the end); it never opens a dialog and sets every lab title as text. */
(function () {
  "use strict";

  var me = document.currentScript;
  var SURFACE = me && me.getAttribute("data-surface") === "academy" ? "academy" : "app";
  var PAGE_LAB = (me && me.getAttribute("data-lab")) || "";
  var KEY_SEEN = "solve-notify:seen";
  var KEY_CLOSED = "solve-notify:closed";
  var KEY_LAUNCHED = "solve-notify:launched";        // localStorage: this browser has opened the app before
  var KEY_FIRST_LAUNCH = "solve-notify:first-launch"; // sessionStorage: this tab is the app's first launch
  var TOAST_MS = 10000;
  var MAX_TOASTS = 4;
  var TITLE_PREFIX = "✓ Solved – ";

  var inApp = true;
  var bannerSolve = null;
  var ui = {};
  var memory = {};
  var handledHere = {};

  /* ------------------------------------------------------------------ remembered solves */

  function readList(key) {
    var list = (memory[key] || []).slice();
    try {
      var stored = JSON.parse(window.localStorage.getItem(key) || "[]");
      if (Array.isArray(stored)) {
        stored.forEach(function (id) { if (list.indexOf(id) === -1) list.push(id); });
      }
    } catch (e) { /* storage blocked: keep what this page remembers */ }
    return list;
  }

  function remember(key, id) {
    var list = readList(key);
    if (list.indexOf(id) !== -1) return;
    list.push(id);
    list = list.slice(-200);
    memory[key] = list;
    try { window.localStorage.setItem(key, JSON.stringify(list)); } catch (e) { /* in memory only */ }
  }

  function has(key, id) { return readList(key).indexOf(id) !== -1; }

  // solved_at is part of the key: generations start again after `down`, and a browser that remembers an
  // earlier run's "lab:1" must still hear about this run's first solve.
  function solveId(solve) { return solve.lab + ":" + solve.generation + ":" + solve.solved_at; }

  // The app's pill shows only on its first launch in this browser: every page of the tab that first opened the
  // app. After that the switch is in the academy. Where storage is blocked nothing can be remembered, so every
  // launch counts as the first and the pill always shows.
  function isFirstLaunch() {
    try {
      if (window.sessionStorage.getItem(KEY_FIRST_LAUNCH) === "1") return true;
      if (window.localStorage.getItem(KEY_LAUNCHED) === "1") return false;
      window.localStorage.setItem(KEY_LAUNCHED, "1");
      window.sessionStorage.setItem(KEY_FIRST_LAUNCH, "1");
    } catch (e) { /* storage blocked */ }
    return true;
  }

  var seenAtLoad = readList(KEY_SEEN);   // a solve not seen when this page loaded is news to this page

  /* ------------------------------------------------------------------ drawing */

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text) node.textContent = text;
    return node;
  }

  function safeUrl(url) {
    return typeof url === "string" && /^https?:\/\//i.test(url) ? url : "";
  }

  function host(tag) {
    var node = document.createElement(tag);
    node.hidden = true;                                   // until the stylesheet is in
    var root = node.attachShadow({ mode: "open" });
    var css = el("link");
    css.rel = "stylesheet";
    css.href = "/__solve/notify.css";
    css.addEventListener("load", function () { node.hidden = false; });
    root.appendChild(css);
    return { node: node, root: root };
  }

  function build() {
    // The banner sits in the page flow at the very top, pushing the page down while it shows (as PortSwigger's
    // lab header does), so it never covers the app's own top bar. Where the body lays its children out in a
    // row, a grid or upwards, a banner in the flow would land in the wrong place, so there it floats instead.
    var top = host("solve-notify-banner");
    ui.banner = el("div", "banner");
    ui.banner.setAttribute("role", "status");
    ui.banner.hidden = true;
    ui.banner.appendChild(el("span", "tick", "✓"));
    ui.banner.appendChild(el("strong", "headline", "Congratulations, you solved the lab!"));
    ui.bannerTitle = ui.banner.appendChild(el("span", "lab"));
    ui.bannerLink = ui.banner.appendChild(el("a", "academy", "Academy ↗"));
    ui.bannerLink.target = "_blank";
    ui.bannerLink.rel = "noopener";
    var close = ui.banner.appendChild(el("button", "close", "✕"));
    close.type = "button";
    close.setAttribute("aria-label", "Close");
    close.addEventListener("click", function () {
      if (bannerSolve) remember(KEY_CLOSED, solveId(bannerSolve));
      ui.banner.hidden = true;
    });
    var body = window.getComputedStyle(document.body);
    var isFlex = body.display.indexOf("flex") !== -1;
    var isGrid = body.display.indexOf("grid") !== -1;
    if ((isFlex && body.flexDirection !== "column") || isGrid) ui.banner.classList.add("floating");
    top.root.appendChild(ui.banner);
    document.body.insertBefore(top.node, document.body.firstChild);

    // Toasts and the pill float, and their host comes last so the pill is the page's last tab stop, not its first.
    var end = host("solve-notify");
    ui.toasts = el("div", "toasts");
    ui.toasts.setAttribute("aria-live", "polite");
    end.root.appendChild(ui.toasts);
    if (SURFACE === "app" && isFirstLaunch()) {
      ui.pill = el("div", "pill");
      ui.pill.setAttribute("role", "group");
      ui.pill.setAttribute("aria-label", "Solve messages");
      ui.pill.appendChild(el("span", "pill-label", "✓ Solve messages"));
      ui.pillButtons = [true, false].map(function (value) {
        var b = ui.pill.appendChild(el("button", "pill-btn", value ? "On" : "Off"));
        b.type = "button";
        b.addEventListener("click", function () { choose(value); dismissPill(); });
        b.solveValue = value;
        return b;
      });
      end.root.appendChild(ui.pill);
    }
    document.body.appendChild(end.node);
  }

  function showToast(solve) {
    var toast = el("div", "toast");
    toast.setAttribute("role", "status");
    toast.appendChild(el("span", "tick", "✓"));
    toast.appendChild(el("span", "", "Lab solved: "));
    var url = safeUrl(solve.academy_url);
    if (SURFACE === "academy" && url) {
      var link = el("a", "", solve.title);
      link.href = url;
      toast.appendChild(link);
    } else {
      toast.appendChild(el("strong", "", solve.title));
    }
    ui.toasts.appendChild(toast);
    while (ui.toasts.childNodes.length > MAX_TOASTS) ui.toasts.removeChild(ui.toasts.firstChild);
    window.setTimeout(function () { if (toast.parentNode) toast.parentNode.removeChild(toast); }, TOAST_MS);
  }

  function showBanner(solve) {
    // The banner only ever shows the latest solve; one it replaces counts as closed, so a reload never brings
    // an older one back after the learner closed the newer.
    if (bannerSolve && solveId(bannerSolve) !== solveId(solve)) remember(KEY_CLOSED, solveId(bannerSolve));
    bannerSolve = solve;
    ui.bannerTitle.textContent = solve.title;
    var url = safeUrl(solve.academy_url);
    ui.bannerLink.hidden = !url || SURFACE === "academy";
    if (url) ui.bannerLink.href = url;
    ui.banner.hidden = false;
  }

  function clearToasts() {
    while (ui.toasts.firstChild) ui.toasts.removeChild(ui.toasts.firstChild);
  }

  /* ------------------------------------------------------------------ the switch */

  function reflect() {
    (ui.pillButtons || []).forEach(function (b) { b.setAttribute("aria-pressed", String(b.solveValue === inApp)); });
    document.querySelectorAll("[data-solve-switch] [data-solve-value]").forEach(function (b) {
      b.setAttribute("aria-pressed", String((b.getAttribute("data-solve-value") === "on") === inApp));
    });
    if (SURFACE === "app" && !inApp) {
      if (bannerSolve && !ui.banner.hidden) remember(KEY_CLOSED, solveId(bannerSolve));   // Off dismisses it
      ui.banner.hidden = true;
      clearToasts();
    }
  }

  function applySetting(value) {
    inApp = value;
    reflect();
  }

  function choose(value) {
    applySetting(value);
    fetch("/__solve/settings", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ in_app: value })
    }).then(function (r) {
      if (!r.ok) throw new Error("settings " + r.status);
    }).catch(function () {
      fetch("/__solve/settings", { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (s) { if (typeof s.in_app === "boolean") applySetting(s.in_app); })
        .catch(function () { /* the stream's next settings event corrects it */ });
    });
  }

  // Once the learner picks On or Off in the pill, the pill has done its job: it goes, and does not come back on
  // the first launch's other pages or reloads. After that the switch is in the academy.
  function dismissPill() {
    try { window.sessionStorage.removeItem(KEY_FIRST_LAUNCH); } catch (e) { /* storage blocked */ }
    if (ui.pill && ui.pill.parentNode) ui.pill.parentNode.removeChild(ui.pill);
    ui.pill = null;
    ui.pillButtons = null;
  }

  function wireAcademyControls() {
    document.querySelectorAll("[data-solve-switch] [data-solve-value]").forEach(function (b) {
      b.addEventListener("click", function () { choose(b.getAttribute("data-solve-value") === "on"); });
    });
    document.querySelectorAll("[data-solve-desktop]").forEach(function (b) {
      function label() {
        if (!window.isSecureContext) { b.textContent = "Desktop alerts need 127.0.0.1"; b.disabled = true; return; }
        if (!("Notification" in window)) { b.textContent = "Desktop alerts not supported"; b.disabled = true; return; }
        if (Notification.permission === "granted") { b.textContent = "Desktop alerts on"; b.disabled = true; return; }
        if (Notification.permission === "denied") { b.textContent = "Desktop alerts blocked"; b.disabled = true; return; }
        b.textContent = "Desktop alerts";
      }
      label();
      b.addEventListener("click", function () {
        if (window.isSecureContext && "Notification" in window) {
          Promise.resolve(Notification.requestPermission()).then(label, label);
        }
      });
    });
  }

  /* ------------------------------------------------------------------ the academy tab */

  var baseTitle = document.title;

  function markTabUnseen() {
    if (document.hidden && document.title.indexOf(TITLE_PREFIX) !== 0) {
      baseTitle = document.title;
      document.title = TITLE_PREFIX + baseTitle;
    }
  }

  function desktopNotice(solve) {
    if (!document.hidden || !window.isSecureContext || !("Notification" in window)) return;
    if (Notification.permission !== "granted") return;
    try {
      var n = new Notification("Lab solved", { body: solve.title, tag: solveId(solve) });
      n.onclick = function () { window.focus(); n.close(); };
    } catch (e) { /* some browsers only allow notifications from a service worker */ }
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && document.title.indexOf(TITLE_PREFIX) === 0) document.title = baseTitle;
  });

  /* ------------------------------------------------------------------ solves */

  function onSolved(solve) {
    if (!solve || typeof solve.lab !== "string" || typeof solve.title !== "string") return;
    var id = solveId(solve);
    var fresh = seenAtLoad.indexOf(id) === -1 && !handledHere[id];
    handledHere[id] = true;
    remember(KEY_SEEN, id);

    if (SURFACE === "app") {
      if (!inApp) { remember(KEY_CLOSED, id); return; }   // dealt with while Off: never pops up later
      if (fresh) showToast(solve);
      if (!has(KEY_CLOSED, id)) showBanner(solve);
      return;
    }
    if (fresh) {
      showToast(solve);
      markTabUnseen();
      desktopNotice(solve);
    }
    if (PAGE_LAB && solve.lab === PAGE_LAB && !has(KEY_CLOSED, id)) showBanner(solve);
  }

  function handle(type, data) {
    var parsed;
    try { parsed = JSON.parse(data); } catch (err) { return; }
    if (type === "settings" && parsed && typeof parsed.in_app === "boolean") applySetting(parsed.in_app);
    if (type === "solved") onSolved(parsed);
  }

  /* ------------------------------------------------------------------ the stream */

  var direct = null;

  // Without a shared worker: this tab's own stream. In the app it is closed while the tab is hidden, so a
  // learner's background tabs never use up the browser's six connections to the app; the 10-minute replay
  // brings anything missed when the tab is shown again.
  function connectDirect() {
    if (direct || !("EventSource" in window)) return;
    direct = { source: null, retry: null, delay: 3000 };
    function open() {
      direct.retry = null;
      if (SURFACE === "app" && document.hidden) return;
      var source = direct.source = new EventSource("/__solve/events");
      source.addEventListener("open", function () { direct.delay = 3000; });
      source.addEventListener("settings", function (e) { handle("settings", e.data); });
      source.addEventListener("solved", function (e) { handle("solved", e.data); });
      source.addEventListener("error", function () {
        if (source.readyState === 2 && direct.source === source) {   // ended for good (e.g. a 502): start again
          direct.source = null;
          direct.retry = window.setTimeout(open, direct.delay);
          direct.delay = Math.min(direct.delay * 2, 60000);
        }
      });
    }
    if (SURFACE === "app") {
      document.addEventListener("visibilitychange", function () {
        if (document.hidden && direct.source) { direct.source.close(); direct.source = null; }
        else if (!document.hidden && !direct.source && !direct.retry) open();
      });
    }
    open();
  }

  function connect() {
    if (!("SharedWorker" in window)) { connectDirect(); return; }
    try {
      var worker = new SharedWorker("/__solve/notify-worker.js", { name: "solve-notify" });
      worker.addEventListener("error", connectDirect);     // the worker could not start (blocked, missing)
      worker.port.onmessage = function (m) {
        var msg = m.data || {};
        if (msg.type === "unsupported") connectDirect();
        else handle(msg.type, msg.data);
      };
      worker.port.start();
      window.addEventListener("pagehide", function () { worker.port.postMessage("bye"); });
    } catch (e) {
      connectDirect();
    }
  }

  function start() {
    if (document.querySelector("solve-notify")) return;   // added twice to one page: the first copy runs
    build();
    if (SURFACE === "academy") wireAcademyControls();
    reflect();
    connect();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
