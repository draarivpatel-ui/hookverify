'use strict';

// Public adapter: discord. Re-exported from the shared engine.
const { discord } = require('../internal.cjs');

module.exports = { discord, default: discord };
