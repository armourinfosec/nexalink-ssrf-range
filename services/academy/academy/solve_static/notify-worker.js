/* Solve notification: one stream per browser and origin. Copy this file unchanged; served as
   /__solve/notify-worker.js and started by notify.js as a SharedWorker.

   Every tab of the app (or of the academy) talks to this one worker, and the worker holds the only
   /__solve/events connection for that origin. Without it each tab would hold its own long-lived request, and a
   browser allows only six per host and port: a learner with six tabs open would find the app frozen. */
"use strict";

var STREAM = "/__solve/events";
var KEEP_MS = 10 * 60 * 1000;     // what a tab that connects later is told about: the last 10 minutes
var ports = [];
var source = null;
var retry = null;
var delay = 3000;
var settings = null;              // the last settings event, as received
var recent = [];                  // [{data, at}] solved events, as received, newest last
var unsupported = typeof EventSource === "undefined";

function send(port, message) {
  try { port.postMessage(message); } catch (e) { /* the tab has gone */ }
}

function broadcast(message) {
  ports.forEach(function (port) { send(port, message); });
}

function open() {
  retry = null;
  if (unsupported) { broadcast({ type: "unsupported" }); return; }
  source = new EventSource(STREAM);
  source.addEventListener("open", function () { delay = 3000; });
  source.addEventListener("settings", function (e) {
    settings = e.data;
    broadcast({ type: "settings", data: e.data });
  });
  source.addEventListener("solved", function (e) {
    var now = Date.now();
    recent = recent.filter(function (r) { return now - r.at < KEEP_MS; });
    if (recent.some(function (r) { return r.data === e.data; })) return;   // a replay after reconnecting
    recent.push({ data: e.data, at: now });
    recent = recent.slice(-50);
    broadcast({ type: "solved", data: e.data });
  });
  source.addEventListener("error", function () {
    // A dropped connection is retried by the browser; an answer such as 502 from the gateway while the
    // training side restarts ends the stream for good, so start a new one, waiting longer each time.
    if (source && source.readyState === 2) {
      source = null;
      retry = setTimeout(open, delay);
      delay = Math.min(delay * 2, 60000);
    }
  });
}

self.onconnect = function (event) {
  var port = event.ports[0];
  ports.push(port);
  port.onmessage = function (m) {
    if (m.data === "bye") ports = ports.filter(function (p) { return p !== port; });
  };
  port.start();
  if (unsupported) { send(port, { type: "unsupported" }); return; }
  if (settings !== null) send(port, { type: "settings", data: settings });
  var now = Date.now();
  recent.forEach(function (r) { if (now - r.at < KEEP_MS) send(port, { type: "solved", data: r.data }); });
  if (!source && !retry) open();
};
