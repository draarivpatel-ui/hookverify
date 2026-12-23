'use strict';

// Public adapter: slack. Re-exported from the shared engine.
const { slack } = require('../internal.cjs');

module.exports = { slack, default: slack };
