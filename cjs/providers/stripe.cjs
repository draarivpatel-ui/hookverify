'use strict';

// Public adapter: stripe. Re-exported from the shared engine.
const { stripe } = require('../internal.cjs');

module.exports = { stripe, default: stripe };
