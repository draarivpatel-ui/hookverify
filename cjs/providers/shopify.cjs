'use strict';

// Public adapter: shopify. Re-exported from the shared engine.
const { shopify } = require('../internal.cjs');

module.exports = { shopify, default: shopify };
