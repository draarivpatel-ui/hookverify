'use strict';

// Public adapter: github. Re-exported from the shared engine.
const { github } = require('../internal.cjs');

module.exports = { github, default: github };
