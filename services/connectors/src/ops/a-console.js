'use strict';
// Starts the connectors service console on loopback (src/console.js).
const consoleServer = require('../console.js');

function register(worker) {
  consoleServer.start(worker);
}

module.exports = { register };
