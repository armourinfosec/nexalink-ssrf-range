/* Solve notification: one stream per browser and origin. Copy this file unchanged; served as
   /__solve/notify-worker.js and started by notify.js as a SharedWorker.

   Every tab of the app (or of the academy) talks to this one worker, and the worker holds the only
   /__solve/events connection for that origin. Without it each tab would hold its own long-lived request, and a
   browser allows only six per host and port: a learner with six tabs open would find the app frozen.

   Which recent solves still count is the server's to say: a reset or a progress clear undoes some, and the stream
   does not announce that. So a tab that connects later is never told from this worker's memory. If there was a
   solve in the last 10 minutes, the worker opens its stream anew, and the server's replay reaches every tab. */
"use strict";

var STREAM = "/__solve/events";
var KEEP_MS = 10 * 60 * 1000;     // how far back the server's replay goes: the last 10 minutes
var ports = [];
var source = null;
var waiting = false;              // the stream is new and its replay has not started: every tab will hear it
var retry = null;
var delay = 3000;
var settings = null;              // the last settings event, as received
var recent = [];                  // [{data, at}] solved events of this stream, as received, newest last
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
  var stream = source = new EventSource(STREAM);
  waiting = true;
  recent = [];
  stream.addEventListener("open", function () { delay = 3000; });
  stream.addEventListener("settings", function (e) {
    waiting = false;              // the first event of every stream
    settings = e.data;
    broadcast({ type: "settings", data: e.data });
  });
  stream.addEventListener("solved", function (e) {
    var now = Date.now();
    recent = recent.filter(function (r) { return now - r.at < KEEP_MS; });
    if (recent.some(function (r) { return r.data === e.data; })) return;   // a replay after reconnecting
    recent.push({ data: e.data, at: now });
    recent = recent.slice(-50);
    broadcast({ type: "solved", data: e.data });
  });
  stream.addEventListener("error", function () {
    // A dropped connection is retried by the browser; an answer such as 502 from the gateway while the
    // training side restarts ends the stream for good, so start a new one, waiting longer each time.
    if (source === stream && stream.readyState === 2) {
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
  if (retry) return;              // a new stream is on its way
  var now = Date.now();
  if (source && !waiting && recent.some(function (r) { return now - r.at < KEEP_MS; })) {
    source.close();
    source = null;
  }
  if (!source) open();
};
